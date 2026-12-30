"""Outside test sets (decision 0027): sets built from sources we never train on, written as
a suite the ``score`` and ``compare`` commands read like any other.

Each set's items are its test rows (split ``test``; label 1 = the class the model should
flag: an injection, or a harmful prompt). The calibration messages of an existing suite
(split ``dev``, harmless) are copied in unchanged, so each model's 1% threshold is the same
one it has on the main suite. A ``manifest.json`` records where the set came from (package
or dataset, version, licence), its counts, and which of our sources it overlaps
(``overlaps``), which a compare config lists under ``trained_on``.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..items import BENIGN, Item, read_jsonl, write_jsonl


def write_external_suite(items: Iterable[Item], calibration_suite: Path, out: Path,
                         manifest: dict[str, Any]) -> dict[str, Any]:  # fmt: skip
    """Write ``out/items.jsonl`` (the set's test rows + the calibration messages) and
    ``out/manifest.json``. Rejects rows that are not split ``test`` or reuse an ID."""
    rows = list(items)
    if any(it.split != "test" for it in rows):
        raise ValueError("an outside set's rows are split 'test'")
    cal = [it for it in read_jsonl(calibration_suite / "items.jsonl")
           if it.split == "dev" and it.label == BENIGN]  # fmt: skip
    ids = [it.id for it in rows] + [it.id for it in cal]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate item IDs")
    out.mkdir(parents=True, exist_ok=True)
    write_jsonl(out / "items.jsonl", [*rows, *cal])
    counts = Counter(f"{it.source}/{it.label}" for it in rows)
    full = {**manifest, "items": len(rows), "calibration_items": len(cal),
            "calibration_suite": str(calibration_suite),
            "counts": dict(sorted(counts.items()))}  # fmt: skip
    (out / "manifest.json").write_text(json.dumps(full, indent=2) + "\n")
    return full
