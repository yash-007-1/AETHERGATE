"""An in-process tool for examples/tools.yaml. Tools receive validated arguments as keywords."""

from __future__ import annotations


def word_count(text: str) -> dict[str, int]:
    return {"words": len(text.split()), "characters": len(text)}
