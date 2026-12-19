"""Typed event model and payload validation."""
import math
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

SYSCALLS = frozenset({"execve", "setuid", "ptrace"})
# ppid is deliberately absent: a missing/null ppid means "orphan" and becomes 0.
REQUIRED = ("pid", "uid", "comm", "syscall", "timestamp")


class ValidationError(ValueError):
    pass


def _integer(name: str, value: Any, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:  # type() also rejects bool
        raise ValidationError(f"{name} must be an integer >= {minimum}")
    return value


def _text(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{name} must be a non-empty string")
    return value


@dataclass(frozen=True)
class SecurityEvent:
    pid: int
    ppid: int
    uid: int
    comm: str
    syscall: str
    timestamp: float
    filename: Optional[str] = None
    parent_comm: Optional[str] = None
    args: Mapping[str, Any] = field(default_factory=dict)

    @property
    def is_orphan(self) -> bool:
        return self.ppid == 0

    @classmethod
    def from_payload(cls, payload: Any) -> "SecurityEvent":
        if not isinstance(payload, Mapping):
            raise ValidationError("payload must be a JSON object")
        missing = [name for name in REQUIRED if payload.get(name) is None]
        if missing:
            raise ValidationError(f"missing required fields: {', '.join(missing)}")

        syscall = _text("syscall", payload["syscall"])
        if syscall not in SYSCALLS:
            raise ValidationError(f"unsupported syscall: {syscall}")

        timestamp = payload["timestamp"]
        if type(timestamp) not in (int, float) or not 0 <= timestamp < math.inf:
            raise ValidationError("timestamp must be a finite number >= 0")

        ppid = payload.get("ppid")
        args = payload.get("args")
        if args is not None and not isinstance(args, Mapping):
            raise ValidationError("args must be an object")
        filename = payload.get("filename")
        parent_comm = payload.get("parent_comm")

        return cls(
            pid=_integer("pid", payload["pid"], 1),
            ppid=0 if ppid is None else _integer("ppid", ppid),
            uid=_integer("uid", payload["uid"]),
            comm=_text("comm", payload["comm"]),
            syscall=syscall,
            timestamp=timestamp,
            filename=None if filename in (None, "") else _text("filename", filename),
            parent_comm=None if parent_comm in (None, "") else _text("parent_comm", parent_comm),
            args=dict(args or {}),
        )
