import json
import time

import pytest

from ebpf_probe.replay import replay
from event_collector import EventCollector, ProcessTree, SecurityEvent, ValidationError
from pipeline import run


def event(**changes):
    base = {"pid": 200, "ppid": 100, "uid": 1000, "comm": "nginx", "syscall": "execve",
            "timestamp": 1, "filename": "/bin/bash"}
    base.update(changes)
    return base


@pytest.mark.parametrize("name", ["pid", "uid", "comm", "syscall", "timestamp"])
def test_missing_required_field(name):
    payload = event()
    del payload[name]
    with pytest.raises(ValidationError, match=name):
        SecurityEvent.from_payload(payload)


@pytest.mark.parametrize("changes", [
    {"pid": True}, {"pid": 0}, {"ppid": -1}, {"uid": "33"}, {"comm": ""},
    {"syscall": "open"}, {"timestamp": float("nan")}, {"args": []},
])
def test_invalid_values(changes):
    with pytest.raises(ValidationError):
        SecurityEvent.from_payload(event(**changes))


@pytest.mark.parametrize("ppid", [0, None, "absent"])
def test_orphans(ppid):
    payload = event(ppid=ppid)
    if ppid == "absent":
        del payload["ppid"]
    parsed = SecurityEvent.from_payload(payload)
    assert parsed.is_orphan
    assert [n.pid for n in ProcessTree().observe(parsed)] == [200]


def test_chain_depth_cycles_and_capacity():
    collector = EventCollector(ProcessTree(max_processes=5))
    chains = [c for _, c in collector.collect(event(pid=p, ppid=p - 1) for p in range(2, 12))]
    assert [n.pid for n in chains[-1]] == [7, 8, 9, 10, 11]
    assert len(collector.tree) == 5
    cyclic = [c for _, c in EventCollector().collect([event(pid=1, ppid=2), event(pid=2, ppid=1)])]
    assert [n.pid for n in cyclic[-1]] == [1, 2]


@pytest.mark.parametrize("changes,technique", [
    ({}, "T1059.004"),
    ({"comm": "app", "uid": 33, "filename": "/usr/bin/python3.12"}, "T1059.006"),
    ({"comm": "app", "parent_comm": "php-fpm8.3"}, "T1059.004"),
])
def test_alerts(changes, technique):
    [alert] = run([event(**changes)])
    report = json.loads(alert.to_json())
    assert report["severity"] == "HIGH"
    assert report["mitre_technique"] == technique
    assert isinstance(report["risk_score"], float)
    assert 0.0 <= report["risk_score"] <= 100.0
    assert report["process_chain"][-1]["pid"] == 200


def test_web_ancestor_beyond_direct_parent():
    stream = [
        event(pid=100, ppid=1, comm="systemd", filename="/usr/sbin/nginx"),
        event(pid=200, ppid=100, comm="worker", filename="/usr/bin/env"),
        event(pid=300, ppid=200, comm="env", filename="/bin/sh"),
    ]
    [alert] = run(stream)
    assert [n["comm"] for n in alert.process_chain][-3:] == ["nginx", "env", "sh"]


@pytest.mark.parametrize("changes", [
    {"comm": "bash"}, {"filename": "/usr/bin/ls"}, {"filename": None}, {"syscall": "ptrace"},
])
def test_no_alert(changes):
    assert run([event(**changes)]) == []


def test_replay_is_deterministic_and_skips_bad_rows(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(json.dumps(event()) + "\nnot json\n[1]\n")
    collector = EventCollector()
    first = run(replay(path), collector)
    assert first == run(replay(path))
    assert len(first) == 1 and collector.rejected == 2


@pytest.mark.parametrize("uid", [1000, 33], ids=["no-alerts", "all-alerts"])
def test_1000_events_under_50ms(tmp_path, uid):
    path = tmp_path / "load.jsonl"
    path.write_text("\n".join(
        json.dumps(event(pid=i + 2, ppid=i + 1, uid=uid, comm="app", timestamp=i))
        for i in range(1000)))
    timings = []
    for _ in range(5):
        start = time.perf_counter()
        output = [a.to_json() for a in run(replay(path))]
        timings.append(time.perf_counter() - start)
    assert len(output) == (1000 if uid == 33 else 0)
    assert sorted(timings)[2] < 0.050, timings  # median damps scheduler noise
