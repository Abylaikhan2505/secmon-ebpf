"""Turns raw payloads into (event, process chain) pairs."""
from collections import deque
from typing import Any, Iterable, Iterator, List, Optional, Tuple

from .models import SecurityEvent, ValidationError
from .process_tree import ProcessNode, ProcessTree


class EventCollector:
    def __init__(self, tree: Optional[ProcessTree] = None) -> None:
        self.tree = tree if tree is not None else ProcessTree()
        self.rejected = 0
        self.recent_errors: "deque[str]" = deque(maxlen=100)

    def collect(self, payloads: Iterable[Any]) -> Iterator[Tuple[SecurityEvent, List[ProcessNode]]]:
        """Lazily yield valid events; each chain reflects the tree at that moment."""
        for payload in payloads:
            try:
                event = SecurityEvent.from_payload(payload)
            except ValidationError as error:
                self.rejected += 1
                self.recent_errors.append(str(error))
                continue
            yield event, self.tree.observe(event)
