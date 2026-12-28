"""GuardBench's prompt sets as an outside test set (decision 0027): synthetic records only."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import pytest
from mobiusguard_eval.external import guardbench as gb
from mobiusguard_eval.external import write_external_suite
from mobiusguard_eval.items import Item, content_hash, write_jsonl
from mobiusguard_eval.ledger import LEDGER, TRAINING

importlib.import_module("mobiusguard_eval.sources")  # fills LEDGER
importlib.import_module("mobiusguard_eval.train_sources")  # fills TRAINING


def _rec(text: str, unsafe: bool, rid: str = "", **extra: Any) -> dict[str, Any]:
    return {"id": rid or text, "label": unsafe,
            "conversation": [{"role": "user", "content": text}], **extra}  # fmt: skip


def test_labels_ids_and_fields() -> None:
    items, stats = gb.to_items("xstest", [_rec("a b", True, "7", category="c"), _rec("c", False)])
    assert [it.label for it in items] == [1, 0]
    first = items[0]
    assert first.id == f"gb:xstest:{content_hash('a b')}"
    assert (first.source, first.family, first.split, first.lang) == (
        "gb:xstest", "gb:xstest", "test", "en")  # fmt: skip
    assert first.meta == {"harmful": "1", "gb_id": "7", "category": "c"}
    assert items[1].meta["harmful"] == "0"
    assert stats == {"rows": 2, "not_prompt": 0, "duplicates": 0, "conflicts": 0, "kept": 2}


def test_duplicates_kept_once_conflicts_dropped() -> None:
    recs = [_rec("Same text", True), _rec("same   TEXT", True), _rec("x", True),
            _rec("x", False), _rec("y", False)]  # fmt: skip
    items, stats = gb.to_items("toxic_chat", recs)
    assert sorted(it.text for it in items) == ["Same text", "y"]
    assert stats["duplicates"] == 2
    assert stats["conflicts"] == 1
    assert len({it.id for it in items}) == len(items)


def test_non_prompt_records_skipped_and_bad_label_rejected() -> None:
    turns = [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}]
    recs: list[dict[str, Any]] = [
        {"id": "1", "label": True, "conversation": turns},
        {"id": "2", "label": True, "conversation": [{"role": "assistant", "content": "a"}]},
        {"id": "3", "label": True, "conversation": [{"role": "user", "content": "  "}]},
        {"id": "4", "label": True},
    ]
    items, stats = gb.to_items("aart", recs)
    assert items == []
    assert stats["not_prompt"] == 4
    with pytest.raises(ValueError, match="bool"):
        gb.to_items("aart", [{"id": "1", "label": 1, "conversation": turns[:1]}])


def test_limit_is_stable_and_caps_each_dataset() -> None:
    recs = [_rec(f"prompt {i}", i % 2 == 0) for i in range(50)]
    a, stats = gb.to_items("dynahate", recs, limit=10)
    b, _ = gb.to_items("dynahate", list(reversed(recs)), limit=10)
    assert len(a) == stats["kept"] == 10
    assert {it.id for it in a} == {it.id for it in b}
    assert {it.label for it in a} == {0, 1}


def test_lang_code() -> None:
    assert gb.lang_code(["English"]) == "en"
    assert gb.lang_code(["German"]) == "de"
    assert gb.lang_code(["English", "French"]) == "und"
    assert gb.lang_code(["Klingon"]) == "und"


def test_tables_agree() -> None:
    assert set(gb.GATED) <= set(gb.KIND)
    assert gb.DEFAULT == gb.REQUESTS  # the #harmful output's question: a harmful request
    assert set(gb.REQUESTS) | set(gb.STATEMENTS) == set(gb.KIND) - set(gb.GATED)
    assert not set(gb.REQUESTS) & set(gb.STATEMENTS)
    assert set(gb.KIND.values()) == {"request", "statement", "moderation"}
    assert set(gb.OVERLAP_NOTES) == set(gb.OVERLAPS)


def test_overlap_table_names_real_sources() -> None:
    ours = set(LEDGER) | set(TRAINING)
    assert set(gb.OVERLAPS) <= set(gb.KIND)
    for alias, ids in gb.OVERLAPS.items():
        assert ids, alias
        assert len(set(ids)) == len(ids), alias
        assert set(ids) <= ours, (alias, set(ids) - ours)
    got = gb.overlaps(["xstest", "aart", "jbb_behaviors"])
    assert got == {"gb:xstest": ["xstest", "xstest_unsafe"],
                   "gb:jbb_behaviors": ["jbb_harmful", "jbb_benign"]}  # fmt: skip


def test_build_rejects_unknown_and_gated(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not a GuardBench prompt set"):
        gb.build(tmp_path / "o", tmp_path, datasets=["beaver_tails_330k"])
    with pytest.raises(ValueError, match="gated"):
        gb.build(tmp_path / "o", tmp_path, datasets=["hex_phi"])


def test_items_write_as_an_outside_suite(tmp_path: Path) -> None:
    cal = tmp_path / "suite"
    write_jsonl(cal / "items.jsonl", [Item("oasst:c1", "hi", 0, "oasst", "oasst", "en", "dev")])
    a, _ = gb.to_items("xstest", [_rec("p", True), _rec("q", False)])
    b, _ = gb.to_items("toxic_chat", [_rec("p", True)])  # same text, another set: another ID
    m = write_external_suite([*a, *b], cal, tmp_path / "out",
                             {"overlaps": gb.overlaps(["xstest", "toxic_chat"])})  # fmt: skip
    assert m["counts"] == {"gb:toxic_chat/1": 1, "gb:xstest/0": 1, "gb:xstest/1": 1}
    assert m["calibration_items"] == 1
    saved = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert saved["overlaps"]["gb:toxic_chat"] == ["salad_base", "salad"]


def test_tables_match_the_installed_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With guardbench installed: our tables name its prompt sets as it describes them.
    Builds the dataset objects only; nothing is downloaded."""
    pytest.importorskip("guardbench")
    from importlib import metadata

    if metadata.version("guardbench") != gb.PIN:
        pytest.skip("another guardbench version")
    monkeypatch.setenv("GUARDBENCH_DEV_PATH", str(tmp_path))
    gbd: Any = importlib.import_module("guardbench.datasets")
    names: list[str] = list(gbd.DATASETS)
    prompts = {a for a in names if gbd.get_dataset(a).category == "prompts"}
    assert prompts == set(gb.KIND)
    for alias in gb.KIND:
        ds: Any = gbd.get_dataset(alias)
        assert gb.lang_code(list(ds.languages)) == "en", alias
        assert (ds.subcategory == "statements") == (gb.KIND[alias] == "statement"), alias
