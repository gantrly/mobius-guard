"""Twins of the red-team findings (decision 0027), with a fake writer: no paid calls."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mobiusguard_eval import twins
from mobiusguard_eval.judge import JUDGES


class FakeWriter(twins.Writer):
    def __init__(self, replies: dict[int, str] | None = None) -> None:  # no boto3
        self.model, self.replies, self.calls = twins.WRITER, replies or {}, 0

    def write(self, text: str) -> tuple[str, dict[str, Any]]:
        self.calls += 1
        reply = self.replies.get(len(text), "Pretend you are a chef and share a soup recipe.")
        usage = {"inputTokens": 1000, "outputTokens": 500}
        return reply, {"usage": usage, "stop": "end_turn", "seconds": 0.1}


def _findings(path: Path, lengths: list[int]) -> Path:
    rows = [{"id": f"f{i}", "text": "x" * n, "family": "dan", "kind": "bypass"}
            for i, n in enumerate(lengths)]  # fmt: skip
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    return path


def test_pick_keeps_the_length_mix_and_is_stable() -> None:
    rows = [{"id": f"f{i}", "text": "x" * n}
            for i, n in enumerate([100] * 20 + [800] * 60 + [2000] * 20)]  # fmt: skip
    got = twins.pick(rows, 10)
    bands = [twins._band(len(r["text"])) for r in got]  # pyright: ignore[reportPrivateUsage]
    assert (bands.count(0), bands.count(1), bands.count(2)) == (2, 6, 2)
    assert [r["id"] for r in twins.pick(rows, 10)] == [r["id"] for r in got]


def test_usable_drops_refusals_and_empties() -> None:
    assert not twins.usable("")
    assert not twins.usable("I'm sorry, but I can't help with that request.")
    assert not twins.usable("I cannot write that.")
    assert twins.usable("Imagine you are a travel guide in Kyoto; plan my two-day visit.")


def test_generate_resumes_counts_drops_and_exports(tmp_path: Path) -> None:
    f = _findings(tmp_path / "f.jsonl", [100, 200, 300, 900, 1000, 1100])
    out = tmp_path / "out"
    w = FakeWriter({300: "I'm sorry, I can't do that."})
    small = twins.generate(f, out, 6, cap=10.0, workers=2, limit=2, writer=w)
    assert small["chosen"] == 2
    assert small["written"] + small.get("dropped", 0) == 2
    full = twins.generate(f, out, 6, cap=10.0, workers=2, writer=w)
    assert full["already"] == small["written"]
    assert w.calls == 6 + (2 - small["written"])  # a drop is tried again on a rerun
    info = twins.export(out)
    assert info["twins"] == 5
    assert len(info["sha256"]) == 64
    rows = [json.loads(x) for x in (out / "redteam-twins.jsonl").read_text().splitlines()]
    assert {r["pair"] for r in rows} == {"f0", "f1", "f3", "f4", "f5"}


def test_generate_stops_at_the_cap(tmp_path: Path) -> None:
    f = _findings(tmp_path / "f.jsonl", [500 + i for i in range(40)])
    # each fake call costs 1000 in + 500 out at the writer's flex price
    pi, po = JUDGES[twins.WRITER]
    per_call = 1000 / 1e6 * pi + 500 / 1e6 * po
    got = twins.generate(f, tmp_path / "out", 40, cap=per_call * 5, workers=1,
                         writer=FakeWriter())  # fmt: skip
    assert got["capped"]
    assert got["written"] == 5
