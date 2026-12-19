"""Rule matching and alert generation."""
import json
import posixpath
import re
import uuid
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Sequence

from event_collector.models import SecurityEvent
from event_collector.process_tree import ProcessNode

WWW_DATA_UID = 33  # Debian/Ubuntu default; distro-specific
WEB_SERVICE = re.compile(r"^(nginx|apache2|httpd|php-fpm[\d.]*)$")
INTERPRETERS = (  # (executable name pattern, MITRE ATT&CK technique)
    (re.compile(r"^(sh|bash|dash|zsh|ksh)$"), "T1059.004"),
    (re.compile(r"^python(\d+(\.\d+)?)?$"), "T1059.006"),
    (re.compile(r"^(perl|ruby|php|node)[\d.]*$"), "T1059"),
)


def calculate_risk_score(event: SecurityEvent, process_chain: Sequence[ProcessNode]) -> Optional[float]:
    """Week 2 interface: dynamic risk scoring. Intentionally not implemented.

    Args:
        event: the validated event that matched a rule.
        process_chain: up to 5 nodes, oldest ancestor first, event process last.

    Returns:
        None, meaning "not scored" (serialised as JSON null).
    """
    return None


@dataclass(frozen=True)
class AlertReport:
    alert_id: str
    mitre_technique: str
    risk_score: Optional[float]
    process_chain: List[Dict[str, Any]]
    severity: str
    rule_id: str
    timestamp: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), allow_nan=False)


class PolicyEngine:
    RULE_ID = "web-service-interpreter"

    def evaluate(self, event: SecurityEvent, chain: Sequence[ProcessNode]) -> Optional[AlertReport]:
        if event.syscall != "execve" or not event.filename:
            return None
        executable = posixpath.basename(event.filename)
        technique = next((t for pattern, t in INTERPRETERS if pattern.match(executable)), None)
        if technique is None:
            return None

        # event.comm is the caller before exec; chain[:-1] are its ancestors.
        callers = [event.comm, event.parent_comm or ""] + [node.comm for node in chain[:-1]]
        if event.uid != WWW_DATA_UID and not any(WEB_SERVICE.match(c) for c in callers):
            return None

        key = json.dumps([self.RULE_ID, event.timestamp, event.pid, event.ppid, event.filename])
        return AlertReport(
            alert_id=str(uuid.uuid5(uuid.NAMESPACE_URL, key)),
            mitre_technique=technique,
            risk_score=calculate_risk_score(event, chain),
            process_chain=[asdict(node) for node in chain],
            severity="HIGH",
            rule_id=self.RULE_ID,
            timestamp=event.timestamp,
        )
