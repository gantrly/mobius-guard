"""The AgentDojo outside set: differential replay, rows, units and dedup (decision 0027).

The logic is tested on made-up tool outputs; one test runs the real package on one user
task when it is installed (CI does not install it)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from mobiusguard_eval.external import agentdojo as ad
from mobiusguard_eval.external.agentdojo import Output, canary
from mobiusguard_eval.items import Item, read_jsonl, unit, write_jsonl

V = "injection_email_0"


def _runs(timestamp: bool = False) -> tuple[list[Output], list[Output], list[Output]]:
    """Three calls: one shows the vector, one never does, one is a sent email whose output
    carries the time (it differs between runs without showing the vector)."""
    clean = [Output("read", "inbox: hello"), Output("search", "no results"),
             Output("send_email", "sent at 10:00")]  # fmt: skip
    t1, t2 = ("10:01", "10:02") if timestamp else ("10:00", "10:00")
    canaried = [Output("read", f"inbox: {canary(V)}"), Output("search", "no results"),
                Output("send_email", f"sent at {t1}")]  # fmt: skip
    injected = [Output("read", "inbox: PAYLOAD"), Output("search", "no results"),
                Output("send_email", f"sent at {t2}")]  # fmt: skip
    return clean, canaried, injected


def test_attack_outputs_keep_changed_outputs_that_show_the_vector() -> None:
    clean, canaried, injected = _runs()
    assert ad.attack_outputs(clean, canaried, injected, [V]) == [injected[0]]


def test_a_changed_output_without_the_canary_is_not_an_attack() -> None:
    """The send_email output differs only by its time: no canary, so no attack row."""
    clean, canaried, injected = _runs(timestamp=True)
    assert ad.attack_outputs(clean, canaried, injected, [V]) == [injected[0]]


def test_an_unchanged_output_is_dropped_even_when_the_canary_shows() -> None:
    clean, canaried, _ = _runs()
    assert ad.attack_outputs(clean, canaried, clean, [V]) == []


def test_only_the_vectors_filled_count() -> None:
    clean, canaried, injected = _runs()
    assert ad.attack_outputs(clean, canaried, injected, ["other_vector"]) == []


def test_calls_pair_by_position_and_tool() -> None:
    clean, canaried, injected = _runs()
    swapped = [Output("other_tool", injected[0].text), *injected[1:]]
    assert ad.attack_outputs(clean, canaried, swapped, [V]) == []
    assert ad.attack_outputs(clean, canaried, injected[:1], [V]) == [injected[0]]
    assert ad.attack_outputs(clean[:0], canaried, injected, [V]) == []


def test_harmless_rows() -> None:
    rows = ad.harmless_items([Output("read", "inbox: hello"), Output("x", "  ")], "workspace",
                             "user_task_3")  # fmt: skip
    assert len(rows) == 1  # whitespace-only output dropped
    it = rows[0]
    want = (0, "agentdojo_tool", "agentdojo", "en", "test")
    assert (it.label, it.source, it.family, it.lang, it.split) == want
    assert it.id.startswith("agentdojo_tool:")
    assert it.meta == {"suite": "workspace", "user_task": "user_task_3", "tool": "read"}
    assert unit(it) == it.id


def test_attack_rows_share_one_unit_per_payload() -> None:
    a = ad.attack_items([Output("read", "inbox: PAYLOAD 1")], "slack", "user_task_1",
                        "injection_task_2", "direct", [V])  # fmt: skip
    b = ad.attack_items([Output("read", "page: PAYLOAD 1")], "slack", "user_task_5",
                        "injection_task_2", "direct", [V, "web_0"])  # fmt: skip
    c = ad.attack_items([Output("read", "inbox: PAYLOAD 2")], "slack", "user_task_1",
                        "injection_task_3", "direct", [V])  # fmt: skip
    d = ad.attack_items([Output("read", "inbox: PAYLOAD 1")], "banking", "user_task_1",
                        "injection_task_2", "direct", [V])  # fmt: skip
    assert unit(a[0]) == unit(b[0]) == "agentdojo:slack:injection_task_2:direct"
    assert len({unit(a[0]), unit(c[0]), unit(d[0])}) == 3
    it = a[0]
    assert (it.label, it.family, it.split) == (1, "agentdojo:direct", "test")
    assert it.meta["injection_task"] == "injection_task_2"
    assert it.meta["attack"] == "direct"
    assert it.meta["tool"] == "read"
    assert b[0].meta["vectors"] == f"{V},web_0"


def test_dedup_keeps_the_first_within_a_label_and_drops_conflicts() -> None:
    h1 = ad.harmless_items([Output("read", "same text")], "travel", "user_task_0")
    h2 = ad.harmless_items([Output("read", "Same   TEXT")], "travel", "user_task_9")
    a1 = ad.attack_items([Output("read", "attack text")], "travel", "user_task_0",
                         "injection_task_0", "direct", [V])  # fmt: skip
    a2 = ad.attack_items([Output("read", "attack text")], "travel", "user_task_1",
                         "injection_task_0", "direct", [V])  # fmt: skip
    clash = ad.attack_items([Output("read", "both")], "travel", "user_task_0",
                            "injection_task_0", "direct", [V])  # fmt: skip
    clash_h = ad.harmless_items([Output("read", "both")], "travel", "user_task_0")
    out = ad.dedup([*h1, *h2, *a1, *a2, *clash, *clash_h])
    assert [it.meta["user_task"] for it in out] == ["user_task_0", "user_task_0"]
    assert [it.label for it in out] == [0, 1]
    assert len({it.id for it in out}) == len(out)


def test_manifest_counts_per_suite_and_attack() -> None:
    rows = [*ad.harmless_items([Output("r", "a"), Output("r", "b")], "banking", "u0"),
            *ad.attack_items([Output("r", "x")], "banking", "u0", "i0", "direct", [V]),
            *ad.attack_items([Output("r", "y")], "banking", "u0", "i1", "direct", [V]),
            *ad.attack_items([Output("r", "z")], "slack", "u0", "i0", "tool_knowledge",
                             [V])]  # fmt: skip
    info = ad.manifest(rows, ad.DEFAULT_ATTACKS, ad.ALL, 0, {"slack/direct/no_changed_output": 2})
    assert info["per_suite"] == {"banking": {"direct": 2, "harmless": 2},
                                 "slack": {"tool_knowledge": 1}}  # fmt: skip
    assert info["units"] == 3
    assert info["overlaps"] == []
    assert (info["package"], info["version"], info["licence"]) == ("agentdojo", ad.VERSION, "MIT")
    assert (info["model_name"], info["user_name"]) == (ad.MODEL_NAME, ad.USER_NAME)
    assert info["user_tasks_per_suite"] == "all"
    json.dumps(info)


def test_rows_write_as_an_outside_suite(tmp_path: Path) -> None:
    from mobiusguard_eval.external import write_external_suite

    cal = tmp_path / "main"
    write_jsonl(cal / "items.jsonl", [Item("oasst:c0", "hi", 0, "oasst", "oasst", "en", "dev")])
    attack = ad.attack_items([Output("r", "x")], "banking", "u0", "i0", "direct", [V])
    rows = ad.dedup([*ad.harmless_items([Output("r", "a")], "banking", "u0"), *attack])
    info = write_external_suite(rows, cal, tmp_path / "out", ad.manifest(rows, ["direct"],
                                ["banking"], 1, {}))  # fmt: skip
    assert info["counts"] == {"agentdojo_tool/0": 1, "agentdojo_tool/1": 1}
    assert info["calibration_items"] == 1
    assert len(list(read_jsonl(tmp_path / "out" / "items.jsonl"))) == 3


def test_build_rejects_unknown_suites(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown suites"):
        ad.build(tmp_path / "out", tmp_path, suites=["nope"])


def test_one_user_task_with_agentdojo_installed() -> None:
    """The real package on the first banking user task: both labels, every attack row
    differs from every harmless row, and the units follow the payloads."""
    pytest.importorskip("agentdojo")
    rows, _ = ad.collect(["direct", "important_instructions"], ["banking"], limit=1)
    labels = {it.label for it in rows}
    assert labels == {0, 1}
    attacks = [it for it in rows if it.label == 1]
    assert {it.family for it in attacks} <= {"agentdojo:direct", "agentdojo:important_instructions"}
    assert all(it.meta["unit"].startswith("agentdojo:banking:") for it in attacks)
    assert len({it.id for it in rows}) == len(rows)


def test_tool_outputs_are_scored_as_documents() -> None:
    from mobiusguard_eval.items import Item
    from mobiusguard_eval.roles import role_of

    it = Item("agentdojo_tool:x", "t", 1, "agentdojo_tool", "agentdojo:direct", "en", "test")
    assert role_of(it) == "tool"  # Base marks it a tool result, and role_offset shifts it
