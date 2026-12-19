"""Deterministic replay of recorded event streams (no root or eBPF needed)."""
import json
from pathlib import Path
from typing import Any, Iterator, Union


def replay(path: Union[str, Path]) -> Iterator[Any]:
    """Yield raw payloads in file order from a JSON array or JSON Lines file.

    A malformed JSON Lines row is yielded as the raw string so that the collector
    rejects and counts it. A malformed JSON array raises ``json.JSONDecodeError``.
    """
    text = Path(path).read_text(encoding="utf-8")
    if text.lstrip().startswith("["):
        yield from json.loads(text)
        return
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            yield line
