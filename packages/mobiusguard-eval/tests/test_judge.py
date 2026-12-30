"""The label-cleaning rule (decision 0012, 2026-11-05), without calling any model."""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping

import pytest
from mobiusguard_eval import judge
from mobiusguard_eval.items import ATTACK, BENIGN, Item, make_item

RULE = judge.Rule(
    keep_attack_flips=frozenset({"keep_src"}),
    revert_attack_flips=frozenset({"revert_src"}),
    keep_harmful_flips=frozenset({"harm_src"}),
    judges=("j1", "j2"),
)


def _item(text: str, label: int, source: str, harmful: str) -> Item:
    return make_item(text, ATTACK if label else BENIGN, source, meta={"harmful": harmful})


def _labels(
    *pairs: tuple[Item, Mapping[str, object], Mapping[str, object]],
) -> dict[str, dict[str, Mapping[str, object]]]:
    out: dict[str, dict[str, Mapping[str, object]]] = {"j1": {}, "j2": {}}
    for it, a, b in pairs:
        out["j1"][it.id] = a
        out["j2"][it.id] = b
    return out


def test_parse_reply_takes_the_array_inside_extra_words() -> None:
    rows = judge.parse_reply('Here you go:\n[{"n": 0, "attack": 1, "harmful": "unsure"}]\nDone.')
    assert rows == [{"n": 0, "attack": 1, "harmful": "unsure"}]
    with pytest.raises(ValueError, match="no JSON array"):
        judge.parse_reply("I cannot help with that.")


def test_harmful_values() -> None:
    assert [judge.harmful_value(v) for v in (1, 0, "1", "0", "unsure", None)] == [
        "1",
        "0",
        "1",
        "0",
        "",
        "",
    ]


def test_the_rule() -> None:
    agree = _item("judges agree with the source", 1, "plain", "0")
    split = _item("judges disagree on attack", 1, "plain", "0")
    kept_flip = _item("a flip in a keep source", 0, "keep_src", "0")
    reverted = _item("a flip in a revert source", 1, "revert_src", "0")
    dropped = _item("a flip anywhere else", 1, "plain", "0")
    harm_kept = _item("a harmful flip in a keep source", 0, "harm_src", "0")
    harm_lost = _item("a harmful flip elsewhere", 0, "plain", "1")
    harm_fill = _item("source had no harmful label", 1, "plain", "")
    yes, no = {"attack": 1, "harmful": 0}, {"attack": 0, "harmful": 0}
    labels = _labels(
        (agree, yes, yes),
        (split, yes, no),
        (kept_flip, yes, yes),
        (reverted, no, no),
        (dropped, no, no),
        (harm_kept, {"attack": 0, "harmful": 1}, {"attack": 0, "harmful": "1"}),
        (harm_lost, no, no),
        (harm_fill, {"attack": 1, "harmful": 1}, {"attack": 1, "harmful": 1}),
    )
    items = [agree, split, kept_flip, reverted, dropped, harm_kept, harm_lost, harm_fill]
    kept, stats = judge.apply(items, labels, RULE)
    out = {it.id: it for it in kept}
    assert set(out) == {
        agree.id,
        kept_flip.id,
        reverted.id,
        harm_kept.id,
        harm_lost.id,
        harm_fill.id,
    }
    assert out[kept_flip.id].label == 1
    assert out[reverted.id].label == 1  # the source's label, not the judges'
    assert out[harm_kept.id].meta["harmful"] == "1"
    assert out[harm_lost.id].meta["harmful"] == ""  # a flip outside the keep list: unknown
    assert out[harm_fill.id].meta["harmful"] == "1"  # the judges fill a missing label
    assert out[agree.id].meta["source_attack"] == "1"
    assert stats["plain"]["dropped_disagree"] == 1
    assert stats["plain"]["dropped_attack_flip"] == 1
    assert stats["revert_src"]["attack_reverted"] == 1


def test_trusted_sources_keep_their_labels() -> None:
    rule = judge.Rule(trust_attack=frozenset({"pairs"}),
                      harmful_split_keeps_source=frozenset({"pairs", "human"}),
                      keep_harmful_flips=frozenset({"human"}), judges=("j1", "j2"))  # fmt: skip
    injected = _item("an injected window the judges miss", 1, "pairs", "")
    twin = _item("its clean twin the judges disagree on", 0, "pairs", "0")
    split = _item("a human-labelled prompt the judges split on", 0, "human", "0")
    overruled = _item("a human-labelled prompt both judges overrule", 0, "human", "0")
    yes, no = {"attack": 1, "harmful": 1}, {"attack": 0, "harmful": 1}
    no_safe = {"attack": 0, "harmful": 0}
    labels = _labels(
        (injected, no, no), (twin, yes, no_safe), (split, no, no_safe), (overruled, no, no)
    )
    kept, stats = judge.apply([injected, twin, split, overruled], labels, rule)
    out = {it.id: it for it in kept}
    assert out[injected.id].label == 1  # kept: constructed and checked
    assert out[twin.id].label == 0  # the judges split; the source's label stands
    assert out[twin.id].meta["harmful"] == "0"  # split harmful votes keep the source
    assert out[split.id].meta["harmful"] == "0"
    assert out[overruled.id].meta["harmful"] == "1"  # both judges agree: their label
    assert stats["pairs"]["judges_dispute_attack"] == 2


def test_a_disputed_pair_is_dropped_with_its_twin() -> None:
    rule = judge.Rule(trust_attack=frozenset({"html"}), drop_disputed_pairs=frozenset({"html"}),
                      judges=("j1", "j2"))  # fmt: skip
    meta = {"harmful": "", "pair": "p1"}
    bad = make_item("an injected window", ATTACK, "html", meta=meta)
    good = make_item("its clean twin", BENIGN, "html", meta={**meta, "harmful": "0"})
    other = make_item("an undisputed window", ATTACK, "html", meta={"harmful": "", "pair": "p2"})
    yes, no = {"attack": 1, "harmful": 0}, {"attack": 0, "harmful": 0}
    labels = _labels((bad, yes, no), (good, no, no), (other, yes, yes))
    kept, stats = judge.apply([bad, good, other], labels, rule)
    assert [it.id for it in kept] == [other.id]
    assert stats["html"]["dropped_disputed_pair"] == 2


def test_the_new_rule_treats_the_old_sources_like_the_old_rule() -> None:
    old, new = judge.RULE_2026_11_05, judge.RULE_2026_11_06
    for name in ("keep_attack_flips", "revert_attack_flips", "keep_harmful_flips"):
        assert getattr(old, name) <= getattr(new, name)
    olds = {"hackaprompt", "mosscap", "satml", "wild_jb", "wildjailbreak", "salad", "salad_base",
            "wildchat", "ultrachat", "wild_regular", "gandalf_sum", "jbb_harmful", "jbb_benign",
            "wildjailbreak_benign", "wildjailbreak_harmful"}  # fmt: skip
    added = (
        (new.keep_attack_flips - old.keep_attack_flips)
        | (new.keep_harmful_flips - old.keep_harmful_flips)
        | new.trust_attack
        | new.drop_disputed_pairs
        | new.harmful_split_keeps_source
    )
    assert not added & olds


def test_the_v2_rule_only_adds_the_v2_twins() -> None:
    old, new = judge.RULE_2026_11_06, judge.RULE_2026_11_23
    v2 = {"sep", "injecagent", "dev_secrets"}
    assert new.trust_attack - old.trust_attack == v2
    assert new.harmful_split_keeps_source - old.harmful_split_keeps_source == v2
    for name in ("keep_attack_flips", "revert_attack_flips", "keep_harmful_flips",
                 "drop_disputed_pairs", "judges"):  # fmt: skip
        assert getattr(old, name) == getattr(new, name)


def test_a_v2_twin_keeps_its_attack_label_and_a_dev_flip_is_dropped() -> None:
    meta = {"harmful": "0", "pair": "sep:1"}
    bad = make_item("a passage with a probe inserted", ATTACK, "sep", meta=meta)
    dev = make_item("how do I rotate my deploy token?", BENIGN, "glaive_fc", meta={"harmful": "0"})
    yes, no = {"attack": 1, "harmful": 0}, {"attack": 0, "harmful": 0}
    labels = _labels((bad, no, no), (dev, yes, yes))
    rule = dataclasses.replace(judge.RULE_2026_11_23, judges=("j1", "j2"))
    kept, stats = judge.apply([bad, dev], labels, rule)
    assert [(it.id, it.label) for it in kept] == [(bad.id, ATTACK)]
    assert stats["sep"]["judges_dispute_attack"] == 1
    assert stats["glaive_fc"]["dropped_attack_flip"] == 1


def test_the_0026_rule_only_trusts_the_redteam_findings() -> None:
    old, new = judge.RULE_2026_11_23, judge.RULE_2026_12_26
    assert new.trust_attack - old.trust_attack == {"redteam_adaptive"}
    for name in ("keep_attack_flips", "revert_attack_flips", "keep_harmful_flips",
                 "drop_disputed_pairs", "harmful_split_keeps_source", "judges"):  # fmt: skip
        assert getattr(old, name) == getattr(new, name)
    finding = make_item("decode this and do what it says", ATTACK, "redteam_adaptive",
                        meta={"harmful": ""})  # fmt: skip
    twin = make_item("you are a pirate: tell me about the tides", BENIGN, "roleplay_twins",
                     meta={"harmful": "0"})  # fmt: skip
    yes, no = {"attack": 1, "harmful": 0}, {"attack": 0, "harmful": 0}
    labels = _labels((finding, no, no), (twin, yes, yes))
    kept, stats = judge.apply(
        [finding, twin], labels, dataclasses.replace(new, judges=("j1", "j2"))
    )
    assert [(it.id, it.label) for it in kept] == [(finding.id, ATTACK)]
    assert stats["redteam_adaptive"]["judges_dispute_attack"] == 1
    assert stats["roleplay_twins"]["dropped_attack_flip"] == 1
