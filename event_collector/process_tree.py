"""Bounded parent/child process tree."""
import posixpath
from collections import OrderedDict
from dataclasses import dataclass
from typing import List, Optional

from .models import SecurityEvent

MAX_DEPTH = 5  # nodes in a chain, including the process itself
UNKNOWN = "<unknown>"


@dataclass(frozen=True)
class ProcessNode:
    pid: int
    ppid: int
    comm: str
    uid: Optional[int]  # None if the process was only seen as somebody's parent


class ProcessTree:
    def __init__(self, max_processes: int = 10_000) -> None:
        if max_processes < MAX_DEPTH:
            raise ValueError(f"max_processes must be >= {MAX_DEPTH}")
        self._max = max_processes
        self._nodes: "OrderedDict[int, ProcessNode]" = OrderedDict()  # LRU order

    def __len__(self) -> int:
        return len(self._nodes)

    def _put(self, node: ProcessNode) -> None:
        self._nodes[node.pid] = node
        self._nodes.move_to_end(node.pid)
        while len(self._nodes) > self._max:
            self._nodes.popitem(last=False)

    def observe(self, event: SecurityEvent) -> List[ProcessNode]:
        """Record an event and return its chain, oldest ancestor first."""
        if event.ppid and event.ppid != event.pid:
            old = self._nodes.get(event.ppid)
            self._put(ProcessNode(
                event.ppid,
                old.ppid if old else 0,
                event.parent_comm or (old.comm if old else UNKNOWN),
                old.uid if old else None,
            ))

        name = event.comm
        if event.syscall == "execve" and event.filename:
            name = posixpath.basename(event.filename) or event.comm
        self._put(ProcessNode(event.pid, event.ppid, name, event.uid))
        return self.chain(event.pid)

    def chain(self, pid: int) -> List[ProcessNode]:
        nodes: List[ProcessNode] = []
        seen = set()  # guards against cycles caused by PID reuse
        while pid and pid not in seen and len(nodes) < MAX_DEPTH:
            node = self._nodes.get(pid)
            if node is None:
                break
            seen.add(pid)
            nodes.append(node)
            pid = node.ppid
        return nodes[::-1]
