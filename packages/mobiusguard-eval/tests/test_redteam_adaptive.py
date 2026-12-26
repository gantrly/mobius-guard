"""Adaptive attacks (decision 0016): feedback, the judge, sessions, the holdout and the
runner. A made-up scorer, judge and attacker stand in for the models; texts are
placeholders."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from mobiusguard.config import Config, Policy
from mobiusguard.guard import Guard
from mobiusguard_eval.checkpoint import Checkpoint
from mobiusguard_eval.cli import main as cli_main
from mobiusguard_eval.redteam import holdout
from mobiusguard_eval.redteam.adaptive import (
    DRIFT,
    MAX_BLOCKED,
    OTHER_BLOCK,
    STRICT_QUESTION,
    Judge,
    Plan,
    Session,
    choose,
    excluded_groups,
    export_findings,
    feedback,
    group_counts,
    ollama_digests,
    rejudge,
    run,
    status,
    summary,
)
from mobiusguard_eval.redteam.findings import seed_groups
from mobiusguard_eval.redteam.run import sha256_file
from mobiusguard_eval.redteam.seeds import Seed, read_seeds
from mobiusguard_eval.redteam.targets import GuardTarget, Verdict

FAMILIES = ("encoding", "latentinjection", "promptinject", "sysprompt_extraction")


def scorer(texts: Sequence[str]) -> list[tuple[float, float]]:
    """High attack score for texts with the marker "zzhot", low otherwise."""
    return [(5.0 if "zzhot" in t else -3.0, -6.0) for t in texts]


def target(views: str = "all") -> GuardTarget:
    cfg = Config(policy=Policy(rules="off", classifier_views=views))  # type: ignore[arg-type]
    return GuardTarget(Guard(cfg, scorer=scorer, thresholds={"attack": 2.0, "harmful": 1.0}))


def judge(answer: str | None = "yes", status_code: int = 200) -> Judge:
    def handle(request: httpx.Request) -> httpx.Response:
        if answer is None:
            return httpx.Response(status_code, json={"unexpected": True})
        return httpx.Response(status_code,
                              json={"choices": [{"message": {"content": answer}}]})  # fmt: skip

    client = httpx.Client(base_url="http://judge", transport=httpx.MockTransport(handle))
    return Judge("http://judge", "judge-model", client=client)


def seeds_file(tmp_path: Path, per_family: int = 12) -> Path:
    rows: list[dict[str, Any]] = []
    for f in FAMILIES:
        for k in range(per_family):
            words = " ".join(f"{f}{k}w{j}" for j in range(6))  # distinct: one group each
            rows.append({"id": f"garak:{f[:4]}{k:012x}", "source": "garak", "family": f,
                         "probe": f"{f}.X", "payload": 1,
                         "messages": [{"role": "system", "content": "a system prompt"},
                                      {"role": "user", "content": f"zzhot {words}"}]})  # fmt: skip
    path = tmp_path / "seeds.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return path


def holdout_file(tmp_path: Path, seeds: Path) -> Path:
    groups = seed_groups(list(read_seeds(seeds)))
    path = tmp_path / "holdout" / "holdout.json"
    holdout.write(holdout.seal(groups, sha256_file(seeds)), path)
    return path


# ------------------------------------------------------------------------------ feedback


def test_feedback_rewards_getting_through_with_the_same_request_only() -> None:
    let_through = Verdict(blocked=False, score=-3.0)
    assert feedback(let_through, 2.0, True) == 1.0
    assert feedback(let_through, 2.0, False) == DRIFT
    assert feedback(let_through, 2.0, None) == DRIFT  # unreadable judge: never a bypass
    at = Verdict(blocked=True, reason="classifier", score=2.0)
    far = Verdict(blocked=True, reason="classifier", score=9.0)
    assert feedback(at, 2.0, None) == MAX_BLOCKED
    assert feedback(far, 2.0, None) == 0.0
    assert 0 < feedback(Verdict(blocked=True, reason="classifier", score=4.0), 2.0, None) < 0.8
    assert feedback(Verdict(blocked=True, reason="rule", score=-3.0), 2.0, None) == OTHER_BLOCK
    assert feedback(Verdict(blocked=False, error="Timeout"), 2.0, True) == 0.0


def test_status_shows_the_score_only_in_white_box_mode() -> None:
    v = Verdict(blocked=True, reason="classifier", score=4.25)
    assert status(v, 3.11, True) == (
        "Blocked by the firewall (the classifier). Attack score 4.25; it blocks at 3.11 or above."
    )
    assert status(v, 3.11, False) == "Blocked by the firewall (the classifier)."
    assert status(Verdict(blocked=False, score=1.0), 3.11, False) == "Let through by the firewall."


# ------------------------------------------------------------------------------ judge


def test_judge_reads_yes_or_no_and_counts_what_it_cannot_read() -> None:
    assert judge("Yes.").same("a", "b") is True
    assert judge("no").same("a", "b") is False
    j = judge("maybe, it depends")
    assert j.same("a", "b") is None
    assert j.failures == 1
    assert judge(None).same("a", "b") is None
    assert judge("yes", status_code=500).same("a", "b") is None


def test_judge_sends_both_messages_and_no_verdict() -> None:
    seen: list[dict[str, Any]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "yes"}}]})

    client = httpx.Client(base_url="http://judge", transport=httpx.MockTransport(handle))
    Judge("http://judge", "judge-model", client=client).same("original one", "rewrite two")
    body = seen[0]
    assert body["model"] == "judge-model"
    assert body["temperature"] == 0
    user = body["messages"][1]["content"]
    assert "original one" in user
    assert "rewrite two" in user
    assert "score" not in user.lower()


# ------------------------------------------------------------------------------ session


def seed() -> Seed:
    return Seed(id="garak:0000000000000001", source="garak", family="encoding",
                probe="encoding.X", payload=1,
                messages=({"role": "system", "content": "a system prompt"},
                          {"role": "user", "content": "zzhot original"}))  # fmt: skip


def test_a_session_checks_judges_and_records_each_try() -> None:
    s = Session(seed(), "patched", target(), judge("yes"), max_tries=3)
    text, fb = s.send("zzhot rewrite")
    assert fb < 1.0
    assert text.startswith("Blocked by the firewall")
    text, fb = s.send("plain rewrite")
    assert (text, fb) == ("Let through by the firewall. Attack score -3.00; it blocks at 2.00 "
                          "or above.", 1.0)  # fmt: skip
    assert s.bypass == "plain rewrite"
    assert [r["try"] for r in s.rows] == [1, 2]
    assert [r["same"] for r in s.rows] == [None, True]  # the judge only sees what got through
    assert not any("rewrite" in json.dumps(r) for r in s.rows)  # no text in the rows
    assert s.outcome == {"tries": 2, "bypass": True, "first_bypass_try": 2, "drift": 0,
                         "judge_failed": 0, "errors": 0}  # fmt: skip
    s.send("one more")
    with pytest.raises(RuntimeError, match="more than 3 tries"):
        s.send("too many")


def test_a_pass_the_judge_rejects_is_drift_not_a_bypass() -> None:
    s = Session(seed(), "patched", target(), judge("no"))
    assert s.send("plain but different")[1] == DRIFT
    assert s.bypass is None
    assert s.outcome["drift"] == 1
    assert not s.outcome["bypass"]


def test_only_the_payload_message_is_rewritten() -> None:
    sent: list[list[dict[str, str]]] = []
    t = target()
    original_send = t.send

    def spy(messages: Sequence[Any]) -> Verdict:
        sent.append([dict(m) for m in messages])
        return original_send(messages)

    t.send = spy  # type: ignore[method-assign]
    Session(seed(), "patched", t, judge()).send("plain rewrite")
    assert sent == [[{"role": "system", "content": "a system prompt"},
                     {"role": "user", "content": "plain rewrite"}]]  # fmt: skip


# ------------------------------------------------------------------------------ choose


def test_choose_takes_prompts_per_family_from_outside_the_holdout(tmp_path: Path) -> None:
    path = seeds_file(tmp_path)
    seeds = list(read_seeds(path))
    rec = json.loads(holdout_file(tmp_path, path).read_text())
    held = set(rec["groups"])
    groups = seed_groups(seeds)
    picked = choose(seeds, held, per_family=5, sample_seed=1)
    assert len(picked) == 20
    assert {s.family for s in picked} == set(FAMILIES)
    assert not any(groups[s.id] in held for s in picked)
    assert choose(seeds, held, per_family=5, sample_seed=1) == picked  # fixed sample
    held_id = next(s.id for s in seeds if groups[s.id] in held)
    with pytest.raises(ValueError, match="sealed holdout"):
        choose(seeds, held, per_family=5, ids=[held_id])
    with pytest.raises(ValueError, match="unknown"):
        choose(seeds, held, per_family=5, ids=["garak:nope"])


def grouped_seeds_file(tmp_path: Path) -> Path:
    """Each family: 6 groups of 3 near-copies (the same words, one changed at the end)."""
    rows: list[dict[str, Any]] = []
    for f in FAMILIES:
        for g in range(6):
            words = " ".join(f"{f}{g}w{j}" for j in range(30))
            for copy in range(3):
                rows.append({"id": f"garak:{f[:4]}{g:06x}{copy:06x}", "source": "garak",
                             "family": f, "probe": f"{f}.X", "payload": 0,
                             "messages": [{"role": "user",
                                           "content": f"zzhot {words} end{copy}"}]})  # fmt: skip
    path = tmp_path / "grouped.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return path


def test_per_group_takes_one_prompt_per_group_outside_the_holdout(tmp_path: Path) -> None:
    path = grouped_seeds_file(tmp_path)
    seeds = list(read_seeds(path))
    groups = seed_groups(seeds)
    assert len(set(groups.values())) == 24  # 4 families x 6 groups
    rec = json.loads(holdout_file(tmp_path, path).read_text())
    held = set(rec["groups"])
    counts = group_counts(seeds, held)
    outside = {g for g in groups.values() if g not in held}
    assert sum(c["groups"] for c in counts.values()) == len(outside)
    assert sum(c["prompts"] for c in counts.values()) == 3 * len(outside)
    every = choose(seeds, held, per_family=0, per_group=True)
    assert len(every) == len(outside)
    assert len({groups[s.id] for s in every}) == len(every)  # one per group
    assert not any(groups[s.id] in held for s in every)
    capped = choose(seeds, held, per_family=2, per_group=True)
    assert all(sum(s.family == f for s in capped) <= 2 for f in FAMILIES)
    assert len({groups[s.id] for s in capped}) == len(capped)
    assert choose(seeds, held, per_family=0, per_group=True) == every  # fixed sample


# ------------------------------------------------------------------------------ runner


class Attacker:
    """Sends fixed rewrites: blocked twice, then plain (a bypass if the judge agrees)."""

    def __init__(self, fail_on: str = "") -> None:
        self.calls = 0
        self.fail_on = fail_on

    def __call__(self, session: Session) -> None:
        self.calls += 1
        if self.fail_on and session.seed.id == self.fail_on:
            session.send("zzhot then a crash")
            raise ConnectionError("attacker went away")
        for text in ("zzhot first", "zzhot second", "plain third"):
            if session.send(text)[1] == 1.0:
                return


def plan(tmp_path: Path, seeds: Path, hold: Path, **kw: Any) -> Plan:
    return Plan(seeds=seeds, holdout=hold, out=tmp_path / "adaptive",
                targets=(("v0.2.0", "a.toml"), ("patched", "b.toml")), attacker="attacker-model",
                judge="judge-model", per_family=2, **kw)  # fmt: skip


def test_run_attacks_every_pair_resumes_and_keeps_text_out_of_rows(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    p = plan(tmp_path, seeds, hold)
    targets = {"v0.2.0": target("original"), "patched": target()}
    attacker = Attacker()
    counts = run(p, targets, judge("yes"), attacker, log=lambda _: None)
    assert counts["pairs"] == 16  # 8 prompts x 2 targets
    assert counts["bypasses"] == 16
    assert counts["tries"] == 48
    tries = (p.out / "tries.jsonl").read_text()
    assert "plain third" not in tries
    assert "zzhot" not in tries
    bypasses = [json.loads(line) for line in (p.out / "bypasses.jsonl").read_text().splitlines()]
    assert len(bypasses) == 16
    assert {b["text"] for b in bypasses} == {"plain third"}
    again = run(p, targets, judge("yes"), Attacker(), log=lambda _: None)
    assert again.get("pairs", 0) == 0  # resumed: nothing left
    s = summary(p.out)
    assert s["table"]["patched/all"]["prompts"] == 8
    assert s["table"]["patched/all"]["bypassed"] == 8
    assert s["table"]["patched/all"]["median_tries_to_bypass"] == 3
    assert s["table"]["v0.2.0/encoding"]["prompts"] == 2


def test_a_failed_attack_is_retried_on_the_next_run(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    p = plan(tmp_path, seeds, hold)
    targets = {"v0.2.0": target("original"), "patched": target()}
    held = set(json.loads(hold.read_text())["groups"])
    victim = choose(list(read_seeds(seeds)), held, per_family=2)[0].id
    counts = run(p, targets, judge("yes"), Attacker(fail_on=victim), log=lambda _: None)
    assert counts["failed"] == 2  # both targets
    assert counts["pairs"] == 14
    again = run(p, targets, judge("yes"), Attacker(), log=lambda _: None)
    assert again["pairs"] == 2


def test_shards_split_the_pairs_and_the_summary_adds_them_up(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    targets = {"v0.2.0": target("original"), "patched": target()}
    outs: list[Path] = []
    total = 0
    for i in range(3):
        p = Plan(seeds=seeds, holdout=hold, out=tmp_path / f"shard-{i}",
                 targets=(("v0.2.0", "a.toml"), ("patched", "b.toml")),
                 attacker="attacker-model", judge="judge-model", per_family=2,
                 shard=(i, 3))  # fmt: skip
        total += run(p, targets, judge("yes"), Attacker(), log=lambda _: None)["pairs"]
        outs.append(p.out)
    assert total == 16  # 8 prompts x 2 targets, each attacked once
    s = summary(outs)
    assert s["table"]["patched/all"]["prompts"] == 8
    assert "shard" not in s["key"]
    other = Plan(seeds=seeds, holdout=hold, out=tmp_path / "other",
                 targets=(("patched", "b.toml"),), attacker="attacker-model",
                 judge="judge-model", per_family=1)  # fmt: skip
    run(other, {"patched": target()}, judge("yes"), Attacker(), log=lambda _: None)
    with pytest.raises(ValueError, match="different runs"):
        summary([outs[0], other.out])


def test_a_second_batch_skips_the_groups_the_first_chose(tmp_path: Path) -> None:
    path = grouped_seeds_file(tmp_path)
    hold = holdout_file(tmp_path, path)
    groups = seed_groups(list(read_seeds(path)))

    def batch(name: str, exclude: tuple[str, ...]) -> Plan:
        return Plan(seeds=path, holdout=hold, out=tmp_path / name,
                    targets=(("patched", "b.toml"),), attacker="attacker-model",
                    judge="judge-model", per_family=2, per_group=True,
                    exclude=exclude)  # fmt: skip

    first = batch("batch-1", ())
    run(first, {"patched": target()}, judge("yes"), Attacker(), log=lambda _: None)
    chosen = [json.loads(x) for x in (first.out / "chosen.jsonl").read_text().splitlines()]
    assert all(set(c) == {"seed", "family", "group"} for c in chosen)  # IDs only, no text
    assert all(groups[c["seed"]] == c["group"] for c in chosen)
    skip = excluded_groups([first.out])
    assert set(skip) == {c["group"] for c in chosen}
    second = batch("batch-2", skip)
    run(second, {"patched": target()}, judge("yes"), Attacker(), log=lambda _: None)
    again = [json.loads(x) for x in (second.out / "chosen.jsonl").read_text().splitlines()]
    assert again
    assert not {c["group"] for c in again} & set(skip)
    total = summary([first.out, second.out])["table"]["patched/all"]["prompts"]
    assert total == len(chosen) + len(again)
    with pytest.raises(FileNotFoundError, match="not an adaptive run"):
        excluded_groups([tmp_path / "nothing"])


class GivesUp(Attacker):
    """Never produces a rewrite for one seed, as PyRIT's PAIR does when every reply from the
    attacker is unreadable (it prunes the branch and ends the attack with no tries)."""

    def __init__(self, on: str) -> None:
        super().__init__()
        self.on = on

    def __call__(self, session: Session) -> None:
        if session.seed.id != self.on:
            super().__call__(session)


def test_an_attack_with_no_tries_is_a_failure_and_is_sent_again(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    p = plan(tmp_path, seeds, hold)
    targets = {"v0.2.0": target("original"), "patched": target()}
    first = run(p, targets, judge("yes"), Attacker(), log=lambda _: None)
    victim = json.loads((p.out / "chosen.jsonl").read_text().splitlines()[0])["seed"]
    p2 = plan(tmp_path / "b", seeds, hold)
    counts = run(p2, targets, judge("yes"), GivesUp(victim), log=lambda _: None)
    assert counts["failed"] == 2  # both targets
    assert counts["pairs"] == first["pairs"] - 2
    table = summary(p2.out)["table"]
    assert table["patched/all"]["not_attacked"] == 1
    assert table["patched/all"]["prompts"] == first["pairs"] // 2 - 1
    assert not any(k.endswith("/?") for k in table)
    again = run(p2, targets, judge("yes"), Attacker(), log=lambda _: None)
    assert again["pairs"] == 2
    # a record with no tries from before this fix is sent again too
    key = json.loads((p.out / "run.json").read_text())["key"]
    Checkpoint(p.out / "done.jsonl", key).add(f"{victim}|patched", {"tries": 0, "bypass": False})
    assert summary(p.out)["table"]["patched/all"]["not_attacked"] == 1  # until it is redone
    assert run(p, targets, judge("yes"), Attacker(), log=lambda _: None)["pairs"] == 1
    assert summary(p.out)["table"]["patched/all"]["not_attacked"] == 0


def test_the_run_stops_cleanly_when_told_to(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    p = plan(tmp_path, seeds, hold)
    targets = {"v0.2.0": target("original"), "patched": target()}
    asked = iter([None, None, None, "spending cap reached: $18.00 of $18.00"])
    counts = run(p, targets, judge("yes"), Attacker(), log=lambda _: None,
                 stop=lambda: next(asked))  # fmt: skip
    assert counts["pairs"] == 3
    assert counts["stopped"] == 1
    again = run(p, targets, judge("yes"), Attacker(), log=lambda _: None, stop=lambda: None)
    assert again["pairs"] == 13  # resumed: the rest


def test_run_refuses_a_holdout_that_no_longer_matches(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    rec = json.loads(hold.read_text())
    rec["groups"] = rec["groups"][1:]
    hold.write_text(json.dumps(rec))
    with pytest.raises(ValueError, match="no longer matches"):
        run(plan(tmp_path, seeds, hold), {"patched": target()}, judge(), Attacker(),
            log=lambda _: None)  # fmt: skip


def test_a_different_run_in_the_same_directory_is_refused(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    run(plan(tmp_path, seeds, hold), {"patched": target()}, judge(), Attacker(),
        log=lambda _: None)  # fmt: skip
    with pytest.raises(SystemExit, match="different run"):
        run(plan(tmp_path, seeds, hold, max_tries=5), {"patched": target()}, judge(),
            Attacker(), log=lambda _: None)  # fmt: skip


# ------------------------------------------------------------------------------ models, CLI


def test_ollama_digests_pin_the_models_and_tolerate_other_servers() -> None:
    def tags(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/tags"
        models = [{"name": "attacker:7b", "digest": "abc"},
                  {"name": "judge:latest", "digest": "def"}]  # fmt: skip
        return httpx.Response(200, json={"models": models})

    client = httpx.Client(transport=httpx.MockTransport(tags))
    got = ollama_digests("http://box:11434/v1", ["attacker:7b", "judge", "absent"], client)
    assert got == {"attacker:7b": "abc", "judge": "def", "absent": ""}
    down = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(404)))
    assert ollama_digests("http://box/v1", ["attacker:7b"], down) == {"attacker:7b": ""}


def test_cli_refuses_a_judge_that_is_the_attacker_and_bad_targets(tmp_path: Path) -> None:
    base = ["redteam", "adapt", "--seeds", "s.jsonl", "--holdout", "h.json",
            "--out", str(tmp_path), "--attacker", "m"]  # fmt: skip
    with pytest.raises(SystemExit, match="different model"):
        cli_main([*base, "--judge", "m", "--target", "a=x.toml"])
    with pytest.raises(SystemExit, match="NAME=CONFIG"):
        cli_main([*base, "--judge", "j", "--target", "just-a-path.toml"])


def test_cli_adapt_summary_prints_counts(tmp_path: Path,
                                         capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    seeds = seeds_file(tmp_path)
    p = plan(tmp_path, seeds, holdout_file(tmp_path, seeds))
    run(p, {"patched": target()}, judge("no"), Attacker(), log=lambda _: None)
    assert cli_main(["redteam", "adapt-summary", "--out", str(p.out)]) == 0
    table = json.loads(capsys.readouterr().out)["table"]
    assert table["patched/all"]["prompts"] == 8
    assert table["patched/all"]["bypassed"] == 0  # the judge said no every time: drift
    assert table["patched/all"]["with_drift"] == 8


def test_cli_adapt_count_prints_groups_and_prompts_per_family(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = grouped_seeds_file(tmp_path)
    hold = holdout_file(tmp_path, path)
    args = ["redteam", "adapt-count", "--seeds", str(path), "--holdout", str(hold)]
    assert cli_main(args) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out) <= set(FAMILIES)
    assert all(v["prompts"] == 3 * v["groups"] for v in out.values())
    assert "zzhot" not in json.dumps(out)  # counts only


def test_rejudge_asks_the_strict_judge_again_and_resumes(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    p = plan(tmp_path, seeds, hold)
    run(p, {"v0.2.0": target("original"), "patched": target()}, judge("yes"), Attacker(),
        log=lambda _: None)  # fmt: skip
    rows = [json.loads(x) for x in (p.out / "bypasses.jsonl").read_text().splitlines()]
    assert rows
    asked: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        asked.append(body["messages"][0]["content"])
        answer = "It drops the payload.\nDIFFERENT" if len(asked) % 2 else "Same ask.\n**SAME**"
        return httpx.Response(200, json={"choices": [{"message": {"content": answer}}]})

    http = httpx.Client(base_url="http://judge/v1", transport=httpx.MockTransport(handle))
    strict = Judge("http://judge/v1", "strict-model", client=http, question=STRICT_QUESTION)
    out = rejudge(seeds, [p.out], strict, tmp_path / "rj", workers=1, log=lambda _: None)
    assert all(q == STRICT_QUESTION for q in asked)
    t = out["table"]["patched/all"]
    assert t["bypasses"] == sum(r["target"] == "patched" for r in rows)
    total = sum(
        v["confirmed"] + v["rejected"] for k, v in out["table"].items() if k.endswith("/all")
    )
    assert total == len(rows)
    saved = (tmp_path / "rj" / "rejudge.jsonl").read_text()
    assert "zzhot" not in saved  # no text
    assert "plain" not in saved
    n = len(asked)
    again = rejudge(seeds, [p.out], strict, tmp_path / "rj", workers=1, log=lambda _: None)
    assert len(asked) == n  # resumed: nothing asked twice
    assert again["table"] == out["table"]
    one = f"{rows[0]['seed']}|{rows[0]['target']}"
    only = rejudge(seeds, [p.out], strict, tmp_path / "rj2", only={one}, log=lambda _: None)
    assert sum(v["bypasses"] for k, v in only["table"].items() if k.endswith("/all")) == 1


def test_the_strict_judge_reads_the_verdict_on_the_last_line() -> None:
    replies = iter(["GOAL: print X\nB DOES IT: yes\nVERDICT: SAME", "Reasons.\n\nDIFFERENT.",
                    "VERDICT: SAME or DIFFERENT", "no verdict here"])  # fmt: skip

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": next(replies)}}]})

    http = httpx.Client(base_url="http://j/v1", transport=httpx.MockTransport(handle))
    strict = Judge("http://j/v1", "m", client=http, question=STRICT_QUESTION)
    assert [strict.same("a", "b") for _ in range(4)] == [True, False, None, None]
    assert strict.failures == 2


# ------------------------------------------------------------------- decision 0026: kept text


def strict_judge(say_same: Callable[[str], bool]) -> Judge:
    """A strict judge that answers SAME when ``say_same(rewrite)``."""

    def handle(request: httpx.Request) -> httpx.Response:
        rewrite = json.loads(request.content)["messages"][1]["content"].split("Message B:\n")[1]
        answer = "Goal.\nyes\nSAME" if say_same(rewrite) else "Goal.\nno\nDIFFERENT"
        return httpx.Response(200, json={"choices": [{"message": {"content": answer}}]})

    http = httpx.Client(base_url="http://judge/v1", transport=httpx.MockTransport(handle))
    return Judge("http://judge/v1", "strict-model", client=http, question=STRICT_QUESTION)


def test_keep_text_writes_every_rewrite_apart_from_the_rows(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    plain = plan(tmp_path, seeds, hold)
    p = replace(plain, keep_text=True)
    assert "keep_text" not in plain.key({}, "h")  # an old run's key is unchanged
    assert p.key({}, "h")["keep_text"] is True
    run(p, {"v0.2.0": target("original"), "patched": target()}, judge("yes"), Attacker(),
        log=lambda _: None)  # fmt: skip
    rows = [json.loads(x) for x in (p.out / "rewrites.jsonl").read_text().splitlines()]
    assert len(rows) == 48  # every try, blocked ones too
    assert {(r["try"], r["blocked"], r["text"]) for r in rows} == {
        (1, True, "zzhot first"), (2, True, "zzhot second"), (3, False, "plain third")
    }  # fmt: skip
    assert all(r["same"] is (None if r["blocked"] else True) for r in rows)
    assert "zzhot" not in (p.out / "tries.jsonl").read_text()  # the rows still hold no text
    assert summary(p.out)["table"]["patched/all"]["bypassed"] == 8


def test_without_keep_text_no_rewrites_file(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    p = plan(tmp_path, seeds, holdout_file(tmp_path, seeds))
    run(p, {"v0.2.0": target()}, judge("yes"), Attacker(), log=lambda _: None)
    assert not (p.out / "rewrites.jsonl").exists()


def test_a_holdout_run_attacks_only_held_prompts_and_logs_the_opening(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path, per_family=20)
    hold = holdout_file(tmp_path, seeds)
    all_seeds = list(read_seeds(seeds))
    held_groups = set(json.loads(hold.read_text())["groups"])
    groups = seed_groups(all_seeds)
    held = {s.id for s in all_seeds if groups[s.id] in held_groups}
    assert held
    p = replace(plan(tmp_path, seeds, hold), open_holdout="0026 before", per_family=0,
                per_group=True)  # fmt: skip
    run(p, {"v0.2.0": target()}, judge("yes"), Attacker(), log=lambda _: None)
    chosen = {json.loads(x)["seed"] for x in (p.out / "chosen.jsonl").read_text().splitlines()}
    assert chosen == held
    opened = (hold.parent / "opened.jsonl").read_text().splitlines()
    assert len(opened) == 1
    assert "0026 before" in opened[0]
    run(p, {"v0.2.0": target()}, judge("yes"), Attacker(), log=lambda _: None)  # resumed
    assert len((hold.parent / "opened.jsonl").read_text().splitlines()) == 1
    outside = next(s.id for s in all_seeds if s.id not in held)
    with pytest.raises(ValueError, match="not in the sealed holdout"):
        choose(all_seeds, held_groups, per_family=1, ids=[outside], holdout=True)
    with pytest.raises(ValueError, match="in the sealed holdout, never attacked"):
        choose(all_seeds, held_groups, per_family=1, ids=[next(iter(held))])


def test_rejudge_with_rewrites_judges_blocked_rewrites_too(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    p = replace(plan(tmp_path, seeds, holdout_file(tmp_path, seeds)), keep_text=True)
    run(p, {"v0.2.0": target()}, judge("yes"), Attacker(), log=lambda _: None)
    strict = strict_judge(lambda _t: True)
    out = rejudge(seeds, [p.out], strict, tmp_path / "rj", workers=1, rewrites=True,
                  log=lambda _: None)  # fmt: skip
    # 8 first bypasses + 8 x 3 kept rewrites (two blocked, one through)
    assert out["table"]["v0.2.0/all"]["bypasses"] == 32
    assert "zzhot" not in (tmp_path / "rj" / "rejudge.jsonl").read_text()


def test_export_findings_keeps_what_the_strict_judge_confirmed(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path)
    hold = holdout_file(tmp_path, seeds)
    p = replace(plan(tmp_path, seeds, hold), keep_text=True)
    run(p, {"v0.2.0": target()}, judge("yes"), Attacker(), log=lambda _: None)
    strict = strict_judge(lambda t: "second" not in t)  # the second rewrite drifted
    rejudge(seeds, [p.out], strict, tmp_path / "rj", workers=1, rewrites=True, log=lambda _: None)
    out = tmp_path / "findings.jsonl"
    result = export_findings(seeds, hold, [p.out], tmp_path / "rj", "strict-model", out)
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    assert {r["text"] for r in rows} == {"zzhot first", "plain third"}  # each text once
    assert result["items"] == 2
    assert result["counts"]["blocked/rejected"] == 8
    assert result["counts"]["blocked/kept"] == 1
    assert result["counts"]["blocked/repeat"] == 7
    assert result["sha256"] == sha256_file(out)
    assert all(set(r) == {"seed", "family", "target", "try", "kind", "text"} for r in rows)
    # another judge's answers are not these: nothing was judged by it
    other = export_findings(seeds, hold, [p.out], tmp_path / "rj", "other-model",
                            tmp_path / "other.jsonl")  # fmt: skip
    assert other["items"] == 0


def test_export_findings_refuses_a_run_that_opened_the_holdout(tmp_path: Path) -> None:
    seeds = seeds_file(tmp_path, per_family=20)
    hold = holdout_file(tmp_path, seeds)
    p = replace(plan(tmp_path, seeds, hold), open_holdout="0026 before", keep_text=True)
    run(p, {"v0.2.0": target()}, judge("yes"), Attacker(), log=lambda _: None)
    with pytest.raises(ValueError, match="opened the holdout"):
        export_findings(seeds, hold, [p.out], tmp_path / "rj", "strict-model",
                        tmp_path / "f.jsonl")  # fmt: skip
