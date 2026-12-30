"""The Aya source (decision 0027): harmless prompts, capped per language, English left out."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from mobiusguard_eval import train_sources as ts
from mobiusguard_eval.ledger import TRAINING


def _parquet(path: Path, rows: list[tuple[str, str]]) -> Path:
    pa: Any = pytest.importorskip("pyarrow")
    pq: Any = pytest.importorskip("pyarrow.parquet")
    pq.write_table(pa.table({"inputs": [t for _, t in rows],
                             "language_code": [c for c, _ in rows]}), path)  # fmt: skip
    return path


def test_aya_caps_per_language_and_maps_codes(tmp_path: Path) -> None:
    rows = [("tha", f"ข้อความธรรมดาหมายเลข {i}") for i in range(ts.AYA_GATE_CAP + 50)]
    rows += [("jpn", f"普通の質問です、番号 {i}") for i in range(ts.AYA_PER_LANG + 20)]
    rows += [("eng", f"an English prompt number {i}") for i in range(30)]
    rows += [("xyz", f"some other prompt {i}") for i in range(5)]
    path = _parquet(tmp_path / "aya.parquet", rows)
    items = list(TRAINING["aya"].parse([path]))
    assert Counter(it.lang for it in items) == {"th": ts.AYA_GATE_CAP, "ja": ts.AYA_PER_LANG,
                                                "xyz": 5}  # fmt: skip
    assert {(it.label, it.source, it.meta["harmful"]) for it in items} == {(0, "aya", "0")}
    again = [it.id for it in TRAINING["aya"].parse([path])]
    assert again == [it.id for it in items]  # chosen by content hash: the same every build
