# secmon: eBPF security monitoring prototype (Week 1)

## Architecture

    syscall_monitor.bpf.c --ring buffer--> [userspace loader: not built yet]

    replay.py (JSON file) -> EventCollector -> ProcessTree -> PolicyEngine -> AlertReport JSON
                             (validation)      (lineage)      (rules)

`pipeline.py` connects the Python components. The live probe is **not yet connected** to them.

## Setup

Python 3.9+ (tested on 3.12). No root needed for replay or tests.

    pip install -r requirements.txt
    pytest
    python pipeline.py                      # bundled sample: 2 alerts
    python pipeline.py path/to/events.jsonl

Compiling the probe needs clang, libbpf headers and kernel UAPI headers (x86-64 shown):

    clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu \
      -c ebpf_probe/syscall_monitor.bpf.c -o syscall_monitor.bpf.o

Loading it needs root (or suitable BPF capabilities), ring buffer support (kernel 5.8+) and
kernel BTF. It has been compile-checked only, not loaded or run through the verifier.

## Data schemas

### Input event (JSON array or JSON Lines)

| Field | Type | Required | Notes |
|---|---|---|---|
| `pid` | int >= 1 | yes | thread group ID |
| `ppid` | int >= 0 | see note | missing, null or 0 means orphan; stored as 0 |
| `uid` | int >= 0 | yes | caller's real UID |
| `comm` | string | yes | caller's name, **before** an exec takes effect |
| `syscall` | string | yes | `execve`, `setuid` or `ptrace` |
| `timestamp` | number >= 0 | yes | probe uses ns since boot |
| `filename` | string | no | execve target; needed for the interpreter rule |
| `parent_comm` | string | no | identifies parents that started before monitoring |
| `args` | object | no | setuid: `uid`; ptrace: `request`, `target_pid` |

Invalid events are skipped and counted in `EventCollector.rejected`.

The C `struct event` is binary. A loader must map `syscall` 1/2/3 to names, put `arg0`/`arg1`
into `args`, and decode the strings.

### AlertReport

`alert_id` (deterministic UUIDv5), `mitre_technique`, `risk_score` (null until Week 2),
`process_chain` (list of `{pid, ppid, comm, uid}`, oldest first), `severity`, `rule_id`,
`timestamp`.

## Module interfaces

- `ebpf_probe.replay.replay(path)` yields raw payloads in file order.
- `SecurityEvent.from_payload(dict)` returns an event or raises `ValidationError`.
- `ProcessTree(max_processes=10_000).observe(event)` updates the tree and returns the chain.
- `EventCollector.collect(payloads)` yields `(event, chain)` pairs.
- `PolicyEngine.evaluate(event, chain)` returns an `AlertReport` or `None`.
- `calculate_risk_score(event, process_chain) -> float | None` is the Week 2 stub.

## Detection rule: `web-service-interpreter` (HIGH)

Fires when an `execve` targets a shell or interpreter and either the caller's UID is 33
(`www-data`) or the caller, parent or an ancestor is nginx, apache2, httpd or php-fpm.
Techniques: T1059.004 (Unix shell), T1059.006 (Python), T1059 (perl, ruby, php, node).
`setuid` and `ptrace` are collected and tracked, but have no rules yet.

## Design choices

- A chain holds at most 5 processes, **including** the one that made the call.
- The tree holds at most 10,000 processes and evicts the least recently updated.
- 1,000 events must finish in under 50 ms (replay, validation, lineage, rules, JSON output).

## Known limitations

- Events record syscall **attempts**. A failed execve can still alert and rename its tree node.
- No exit or fork tracing: PID reuse or LRU eviction can leave wrong or short lineage.
- `execveat` and the `setreuid`/`setresuid` family are not traced.
- Matching by name can be evaded with a renamed binary or symlink. Process names are
  truncated to 15 characters.
- Legitimate `www-data` jobs (such as cron scripts) will alert. UID 33 is distro-specific.
- Ring buffer drops are not counted. Container PID namespaces are not translated.
