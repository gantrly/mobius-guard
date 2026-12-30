"""The paired comparison (decision 0027)."""

from __future__ import annotations

import json
import random
from pathlib import Path

import numpy as np
import pytest
from mobiusguard_eval.compare import (
    Group,
    Result,
    Scores,
    compare,
    compare_part,
    cut_above,
    decide,
    expand,
    groups,
    holdout_outcomes,
    holm,
    mcnemar,
)
from mobiusguard_eval.items import Item, write_jsonl
from mobiusguard_eval.metrics import threshold_at_fpr

N_CAL = 2000


def _items(n_att: int = 400, n_ben: int = 400, units: int = 0) -> list[Item]:
    out = [Item(f"oasst:c{i}", "t", 0, "oasst", "oasst", "en", "dev") for i in range(N_CAL)]
    out += [Item(f"fam:a{i}", "t", 1, "fam", "fam", "und", "test",
                 cluster=f"u{i % units}" if units else "") for i in range(n_att)]  # fmt: skip
    out += [Item(f"setb:b{i}", "t", 0, "setb", "setb", "und", "test") for i in range(n_ben)]
    return out


def _scores(items: list[Item], att_shift: float, ben_shift: float, seed: int) -> dict[str, float]:
    """Calibration ~ N(0,1); attacks ~ N(2 + att_shift, 1); the harmless set ~ N(ben_shift, 1)."""
    rng = random.Random(seed)
    out: dict[str, float] = {}
    for it in items:
        mu = 2 + att_shift if it.label else (ben_shift if it.source == "setb" else 0.0)
        out[it.id] = rng.gauss(mu, 1)
    return out


def _by(results: list[Result], name: str) -> Result:
    return next(r for r in results if r.name == name)


def test_holm_known_values() -> None:
    assert holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])
    assert holm([0.5]) == [0.5]


def test_mcnemar_exact() -> None:
    assert mcnemar(0, 10) == pytest.approx(2 / 1024)
    assert mcnemar(5, 5) == 1.0
    assert mcnemar(0, 0) == 1.0


def test_cut_matches_threshold_at_fpr() -> None:
    rng = np.random.default_rng(1)
    for n in (50, 999, 2000):
        s = rng.normal(size=n)
        s[:5] = s[5]  # ties at the top
        th = threshold_at_fpr(list(s), 0.01)
        cut = float(cut_above(s[None, :])[0])
        assert int(np.sum(s > cut)) == int(np.sum(s >= th.value))


def _run(items: list[Item], base: list[Scores], cand: list[Scores],
         floor_pairs: list[tuple[Scores, Scores]] | None = None,
         trained_on: frozenset[str] = frozenset()) -> list[Result]:  # fmt: skip
    gs = groups(items, "attack")
    res = compare_part(items, gs, base, cand, floor_pairs or [], trained_on)
    decide(res, key=["fam"])
    return res


def test_same_model_is_no_change() -> None:
    items = _items()
    s = _scores(items, 0, 0, 1)
    res = _run(items, [s], [s])
    for r in res:
        assert r.delta == 0
        assert r.verdict == "no change"


def test_clear_gain_is_better_and_clear_loss_is_worse() -> None:
    items = _items()
    res = _run(items, [_scores(items, 0, 0, 1)], [_scores(items, 1.5, 0, 2)])
    assert _by(res, "fam caught").verdict == "better"
    res = _run(items, [_scores(items, 0, 0, 1)], [_scores(items, 0, 1.5, 2)])
    assert _by(res, "setb blocked").verdict == "worse"
    assert decide(res, key=["fam"])[0] == "worse"


def test_seed_floor_blocks_a_claim() -> None:
    items = _items()
    base, cand = _scores(items, 0, 0, 1), _scores(items, 1.5, 0, 2)
    # a "recipe" whose two seeds differ more than the gain
    pair = (_scores(items, -2, 0, 3), _scores(items, 2, 0, 4))
    res = _run(items, [base], [cand], floor_pairs=[pair])
    r = _by(res, "fam caught")
    assert r.floor > abs(r.delta)
    assert r.verdict == "no change"


def test_contaminated_set_is_never_better_but_can_be_worse() -> None:
    items = _items()
    res = _run(items, [_scores(items, 0, 0, 1)], [_scores(items, 1.5, 1.5, 2)],
               trained_on=frozenset({"fam", "setb"}))  # fmt: skip
    assert _by(res, "fam caught").verdict == "no change"
    assert _by(res, "setb blocked").verdict == "worse"


def test_units_widen_the_interval() -> None:
    flat, clustered = _items(), _items(units=8)
    base = _scores(flat, 0, 0, 1)
    cand = _scores(flat, 0.3, 0, 2)
    w: list[float] = []
    for items in (flat, clustered):
        # same scores, keyed by the same ids: only the units differ
        r = _by(_run(items, [base], [cand]), "fam caught")
        w.append(r.ci95[1] - r.ci95[0])
        assert r.units == (400 if items is flat else 8)
    assert w[1] > w[0]


def test_bootstrap_is_reproducible() -> None:
    items = _items()
    base, cand = _scores(items, 0, 0, 1), _scores(items, 0.2, 0, 2)
    a = _by(_run(items, [base], [cand]), "fam caught")
    b = _by(_run(items, [base], [cand]), "fam caught")
    assert (a.ci95, a.p) == (b.ci95, b.p)


def test_several_seeds_a_side() -> None:
    items = _items()
    base = [_scores(items, 0, 0, s) for s in (1, 2)]
    cand = [_scores(items, 1.5, 0, s) for s in (3, 4)]
    r = _by(_run(items, base, cand), "fam caught")
    assert len(r.per_seed["baseline"]) == 2
    assert len(r.per_seed["candidate"]) == 2
    assert r.verdict == "better"


def test_missing_scores_fail_loudly() -> None:
    items = _items()
    s = _scores(items, 0, 0, 1)
    s.pop("fam:a0")
    with pytest.raises(ValueError, match="without a score"):
        compare_part(items, groups(items, "attack"), [s], [s])


def test_smoke_test_sets_are_not_counted() -> None:
    items = _items() + [Item(f"dev:d{i}", "t", 0, "dev_check", "dev_check", "en", "test")
                        for i in range(8)]  # fmt: skip
    g: list[Group] = groups(items, "attack")
    assert not next(x for x in g if x.name == "dev_check blocked").counted


def _write_run(d: Path, scores: dict[str, float]) -> Path:
    d.mkdir(parents=True)
    with (d / "scores.jsonl").open("w") as f:
        for k, v in scores.items():
            f.write(json.dumps({"id": k, "score": v}) + "\n")
    return d


def test_compare_command_writes_report(tmp_path: Path) -> None:
    items = _items()
    suite = tmp_path / "suite"
    suite.mkdir()
    write_jsonl(suite / "items.jsonl", items)
    b = _write_run(tmp_path / "b", _scores(items, 0, 0, 1))
    c = _write_run(tmp_path / "c", _scores(items, 1.5, 0, 2))
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"title": "t", "key": ["fam"], "parts": [
        {"suite": str(suite), "baseline": [str(b)], "candidate": [str(c)]}]}))  # fmt: skip
    assert compare(cfg, tmp_path / "out") == "better"
    md = (tmp_path / "out" / "compare.md").read_text()
    assert "**Overall: BETTER**" in md
    assert "fam caught" in md
    data = json.loads((tmp_path / "out" / "compare.json").read_text())
    assert data["overall"] == "better"
    assert data["config"]["key"] == ["fam"]


def test_languages_of_the_calibration_source_are_checks() -> None:
    items = _items() + [Item(f"oasst:t{i}", "t", 0, "oasst", "oasst", "th" if i < 120 else "ru",
                             "test") for i in range(150)]  # fmt: skip
    names = {g.name for g in groups(items, "attack")}
    assert "ordinary messages (th) blocked" in names
    assert "ordinary messages (ru) blocked" not in names  # 30 messages: too few


def test_external_sets_check_each_source_both_ways() -> None:
    items = [Item(f"oasst:c{i}", "t", 0, "oasst", "oasst", "en", "dev") for i in range(10)]
    items += [Item(f"x:{i}", "t", i % 2, "gb:x", "gb:x", "en", "test") for i in range(10)]  # type: ignore[arg-type]
    g = {x.name: x.direction for x in groups(items, "external", "out: ")}
    assert g == {"out: gb:x blocked": -1, "out: gb:x caught": +1}


def _ckpt(path: Path, units: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps({"checkpoint": "k", "key": {}})]
    lines += [json.dumps({"unit": u, "data": d}) for u, d in units.items()]
    path.write_text("\n".join(lines) + "\n")


def _holdout_run(d: Path, target: str, bypass: dict[str, bool], strict: dict[str, bool]) -> None:
    _ckpt(d / "run" / "done.jsonl",
          {f"{s}|{target}": {"tries": 3, "bypass": b} for s, b in bypass.items()})  # fmt: skip
    _ckpt(d / "rj" / "rejudge.jsonl", {f"{s}|{target}": {"same": v} for s, v in strict.items()})


def test_holdout_outcomes_need_the_strict_judge(tmp_path: Path) -> None:
    _holdout_run(tmp_path, "xs", {"s1": True, "s2": True, "s3": False, "s4": True},
                 {"s1": True, "s2": False})  # fmt: skip
    out, unread = holdout_outcomes([tmp_path / "run"], [tmp_path / "rj"], "xs")
    assert out == {"s1": True, "s2": False, "s3": False, "s4": False}
    assert unread == 1  # s4: a bypass the strict judge never answered


def test_holdout_fewer_bypasses_after_is_better(tmp_path: Path) -> None:
    seeds = [f"s{i}" for i in range(200)]
    before = {s: i < 100 for i, s in enumerate(seeds)}  # 50% bypassed
    after = {s: i < 40 for i, s in enumerate(seeds)}  # 20%: 60 fixed, none broke
    _holdout_run(tmp_path / "b", "xs", before, before)
    _holdout_run(tmp_path / "a", "xs2", after, after)
    suite = tmp_path / "suite"
    suite.mkdir()
    items = _items()
    write_jsonl(suite / "items.jsonl", items)
    s = _write_run(tmp_path / "s", _scores(items, 0, 0, 1))
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"key": ["holdout"], "parts": [
        {"suite": str(suite), "baseline": [str(s)], "candidate": [str(s)]},
        {"kind": "holdout", "name": "adaptive holdout",
         "before": {"dirs": [str(tmp_path / "b" / "run")], "rejudged": [str(tmp_path / "b" / "rj")],
                    "target": "xs"},
         "after": {"dirs": [str(tmp_path / "a" / "run")], "rejudged": [str(tmp_path / "a" / "rj")],
                   "target": "xs2"}}]}))  # fmt: skip
    assert compare(cfg, tmp_path / "out") == "better"
    row = next(r for r in json.loads((tmp_path / "out" / "compare.json").read_text())["checks"]
               if r["name"] == "adaptive holdout")  # fmt: skip
    assert row["per_seed"] == {"fixed": [60.0], "broke": [0.0]}
    assert row["delta"] == pytest.approx(-0.3)


def test_expand_matches_directories_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for d in ("run/adapt-small/shard-0", "run/adapt-rest/shard-1"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "run/adapt-small/shard-0.log").write_text("")
    monkeypatch.chdir(tmp_path)
    got = expand(["run/adapt-*/shard-*", "plain"])
    assert [str(p) for p in got] == ["run/adapt-rest/shard-1", "run/adapt-small/shard-0", "plain"]
    with pytest.raises(ValueError, match="no directory matches"):
        expand(["run/typo-*"])
