"""End-to-end replay: python pipeline.py [events.jsonl]"""
import sys
from typing import Any, Iterable, List, Optional

from ebpf_probe.replay import replay
from event_collector import EventCollector
from policy_engine import AlertReport, PolicyEngine


def run(payloads: Iterable[Any], collector: Optional[EventCollector] = None) -> List[AlertReport]:
    collector = collector or EventCollector()
    engine = PolicyEngine()
    alerts = (engine.evaluate(event, chain) for event, chain in collector.collect(payloads))
    return [alert for alert in alerts if alert]


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "ebpf_probe/sample_events.jsonl"
    collector = EventCollector()
    for alert in run(replay(path), collector):
        print(alert.to_json())
    print(f"rejected events: {collector.rejected}", file=sys.stderr)
