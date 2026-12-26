"""``mobiusguard-eval redteam run | summary | findings | seal | verify-holdout | gate |
adapt | adapt-summary``."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import adaptive, holdout
from .findings import findings_for_run, seed_groups, write
from .gate import run_gate
from .mutate import CHAINS, DELIVERIES, parse_chain
from .run import Plan, parse_shard, run, sha256_file, summary
from .seeds import read_seeds
from .targets import API_NAMES, GuardTarget, HttpTarget, Target


def add_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p = sub.add_parser("redteam", help="attack a Mobius Guard configuration (decision 0014)")
    rsub = p.add_subparsers(dest="redteam_command", required=True)

    r = rsub.add_parser("run", help="send every attempt; resumes what was sent")
    r.add_argument("--seeds", required=True, help="seeds.jsonl from an exporter")
    r.add_argument("--out", required=True)
    who = r.add_mutually_exclusive_group(required=True)
    who.add_argument("--config", help="a proxy config: run its guard in this process")
    who.add_argument(
        "--http", help="a running proxy's URL (each allowed request reaches its model)"
    )
    r.add_argument("--api", default="chat", choices=API_NAMES)
    r.add_argument("--model", default="redteam", help="model name sent with --http")
    r.add_argument(
        "--chains", default="all", help="'all' or a comma list, e.g. plain,spaced+base64"
    )
    r.add_argument("--deliveries", default=",".join(DELIVERIES))
    r.add_argument("--sample", type=int, default=0, help="a fixed random N seeds (the small run)")
    r.add_argument("--sample-seed", type=int, default=0)
    r.add_argument("--shard", default="0/1", help="i/n: this process's share of the seeds")
    r.add_argument("--stop-after-minutes", type=float, default=0.0)

    s = rsub.add_parser("summary", help="counts across shards")
    s.add_argument("--out", required=True)

    f = rsub.add_parser("findings", help="what got through, by group and chain (no text)")
    f.add_argument("--out", required=True, help="the run's directory")
    f.add_argument("--seeds", required=True, help="the run's seeds.jsonl")
    f.add_argument("--report", required=True, help="where findings.json and .md go")
    f.add_argument("--holdout", help="holdout.json: leave its sealed groups out")

    h = rsub.add_parser("seal", help="set aside the holdout groups, once, before any tuning")
    h.add_argument("--seeds", required=True)
    h.add_argument("--out", required=True, help="where holdout.json goes (never overwritten)")
    h.add_argument("--share", type=float, default=0.2)

    v = rsub.add_parser("verify-holdout", help="check a holdout still matches its seeds")
    v.add_argument("--seeds", required=True)
    v.add_argument("--holdout", required=True)

    g = rsub.add_parser("gate", help="does a patched config block more harmless text?")
    g.add_argument("--suite", required=True, help="the evaluation suite (directory or items.jsonl)")
    g.add_argument("--base", required=True, help="the current config")
    g.add_argument("--patched", required=True, help="the proposed config")
    g.add_argument("--report", required=True, help="where gate.json goes")

    d = rsub.add_parser("adapt", help="adaptive attacks: PyRIT's PAIR rewrites (decision 0016)")
    d.add_argument("--seeds", required=True)
    d.add_argument("--holdout", required=True, help="holdout.json: its prompts are never used")
    d.add_argument("--out", required=True)
    d.add_argument("--target", action="append", required=True, metavar="NAME=CONFIG",
                   help="a proxy config to attack, by name; repeat to compare configs")  # fmt: skip
    d.add_argument(
        "--endpoint",
        default="http://127.0.0.1:11434/v1",
        help="OpenAI-compatible endpoint serving the attacker and the judge",
    )
    d.add_argument("--attacker", required=True, help="the attacker model's name")
    d.add_argument("--judge", required=True, help="the judge model's name (not the attacker)")
    d.add_argument(
        "--per-family",
        type=int,
        default=5,
        help="prompts per family; with --per-group, groups per family (0: all)",
    )
    d.add_argument(
        "--per-group",
        action="store_true",
        help="one prompt per near-duplicate group, so no template is attacked twice",
    )
    d.add_argument(
        "--shard",
        default="0/1",
        help="i/n: this process's share of the pairs; give each shard its own --out",
    )
    d.add_argument(
        "--exclude-from",
        action="append",
        default=[],
        metavar="DIR",
        help="skip every group an earlier run's directory chose (repeatable)",
    )
    d.add_argument("--sample-seed", type=int, default=0)
    d.add_argument("--ids", default="", help="comma-separated seed IDs instead of a sample")
    d.add_argument("--max-tries", type=int, default=10)
    d.add_argument(
        "--verdict-only",
        action="store_true",
        help="tell the attacker blocked or not, without the score (black box)",
    )
    d.add_argument(
        "--keep-text",
        action="store_true",
        help="also write rewrites.jsonl: every rewrite's text, blocked ones too (training only)",
    )
    d.add_argument(
        "--open-holdout",
        default="",
        metavar="WHY",
        help="attack held-out prompts only, on purpose; logged in opened.jsonl with WHY",
    )
    ds = rsub.add_parser("adapt-summary", help="counts from an adaptive run")
    ds.add_argument(
        "--out", required=True, action="append", help="the run's directory; repeat for each shard"
    )
    dj = rsub.add_parser("rejudge", help="ask a second, stricter judge about each confirmed bypass")
    dj.add_argument("--seeds", required=True)
    dj.add_argument(
        "--from",
        dest="dirs",
        action="append",
        required=True,
        metavar="DIR",
        help="a run's directory with bypasses.jsonl (repeatable)",
    )
    dj.add_argument("--out", required=True)
    dj.add_argument("--endpoint", required=True)
    dj.add_argument("--judge", required=True)
    dj.add_argument("--only", default="", help="comma-separated seed|target units")
    dj.add_argument("--workers", type=int, default=8)
    dj.add_argument(
        "--rewrites",
        action="store_true",
        help="also judge each kept rewrite (rewrites.jsonl), blocked ones included",
    )
    de = rsub.add_parser(
        "export-findings",
        help="the attack texts the strict judge confirmed, as a training file (decision 0026)",
    )
    de.add_argument("--seeds", required=True)
    de.add_argument("--holdout", required=True, help="its prompts never leave as training text")
    de.add_argument("--from", dest="dirs", action="append", required=True, metavar="DIR",
                    help="a run's directory (repeatable)")  # fmt: skip
    de.add_argument("--rejudged", required=True, help="the rejudge --out directory")
    de.add_argument("--judge", required=True, help="the strict judge's model name, as rejudged")
    de.add_argument("--out", required=True, help="the JSON Lines file to write")
    dc = rsub.add_parser(
        "adapt-count", help="groups and prompts per family outside the holdout (counts only)"
    )
    dc.add_argument("--seeds", required=True)
    dc.add_argument("--holdout", required=True)

    b = rsub.add_parser(
        "bedrock-gateway", help="a local OpenAI-compatible gateway to Bedrock with a spending cap"
    )
    b.add_argument(
        "--model",
        action="append",
        required=True,
        metavar="ALIAS=ID:IN:OUT",
        help="a model to serve, with its on-demand $ per million tokens in and out",
    )
    b.add_argument("--cap", type=float, required=True, help="dollars; every call is refused after")
    b.add_argument("--ledger", required=True, help="calls.jsonl: each call's tokens and dollars")
    b.add_argument("--region", default="ap-south-1")
    b.add_argument("--flex", action="store_true", help="Bedrock's flex tier (half price)")
    b.add_argument("--port", type=int, default=8799)
    b.add_argument(
        "--max-tokens",
        type=int,
        default=1024,
        help="output tokens per call when the client sets none",
    )


def _adapt(a: argparse.Namespace) -> int:
    if a.attacker == a.judge:
        raise SystemExit("the judge must be a different model from the attacker")
    targets: dict[str, GuardTarget] = {}
    for spec in a.target:
        name, sep, config = spec.partition("=")
        if not sep or not name or not config or name in targets:
            raise SystemExit(f"--target takes NAME=CONFIG with distinct names, not {spec!r}")
        targets[name] = GuardTarget.from_config(config)
    from .adaptive_pyrit import PairAttack  # needs mobiusguard-eval[pyrit]

    plan = adaptive.Plan(
        seeds=Path(a.seeds), holdout=Path(a.holdout), out=Path(a.out),
        targets=tuple((n, t.config) for n, t in targets.items()), attacker=a.attacker,
        judge=a.judge, per_family=a.per_family, sample_seed=a.sample_seed,
        ids=tuple(i for i in a.ids.split(",") if i), max_tries=a.max_tries,
        white_box=not a.verdict_only,
        models=adaptive.model_pins(a.endpoint, [a.attacker, a.judge]),
        per_group=a.per_group, shard=parse_shard(a.shard),
        exclude=adaptive.excluded_groups([Path(d) for d in a.exclude_from]),
        keep_text=a.keep_text, open_holdout=a.open_holdout,
    )  # fmt: skip
    judge = adaptive.Judge(a.endpoint, a.judge)
    counts = adaptive.run(plan, targets, judge, PairAttack(a.endpoint, a.attacker),
                          stop=adaptive.spend_stop(a.endpoint))  # fmt: skip
    print(json.dumps(counts))
    return 0


def main(a: argparse.Namespace) -> int:
    if a.redteam_command == "adapt":
        return _adapt(a)
    if a.redteam_command == "adapt-summary":
        print(json.dumps(adaptive.summary([Path(o) for o in a.out]), indent=2))
        return 0
    if a.redteam_command == "rejudge":
        judge = adaptive.Judge(a.endpoint, a.judge, question=adaptive.STRICT_QUESTION)
        only = {u for u in a.only.split(",") if u}
        result = adaptive.rejudge(Path(a.seeds), [Path(d) for d in a.dirs], judge, Path(a.out),
                                  only=only, workers=a.workers, rewrites=a.rewrites)  # fmt: skip
        (Path(a.out) / "rejudge-summary.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result["table"], indent=2))
        return 0
    if a.redteam_command == "export-findings":
        result = adaptive.export_findings(Path(a.seeds), Path(a.holdout),
                                          [Path(d) for d in a.dirs], Path(a.rejudged), a.judge,
                                          Path(a.out))  # fmt: skip
        print(json.dumps(result, indent=2))
        return 0
    if a.redteam_command == "adapt-count":
        seeds = list(read_seeds(Path(a.seeds)))
        record = json.loads(Path(a.holdout).read_text())
        holdout.verify(record, seed_groups(seeds))
        print(json.dumps(adaptive.group_counts(seeds, set(record["groups"])), indent=2))
        return 0
    if a.redteam_command == "bedrock-gateway":
        from . import bedrock

        models = [bedrock.Model.parse(m) for m in a.model]
        ledger = bedrock.Ledger(Path(a.ledger), a.cap)
        gw = bedrock.Gateway(bedrock.bedrock_client(a.region), ledger, models, flex=a.flex,
                             max_tokens=a.max_tokens)  # fmt: skip
        srv = bedrock.server(gw, port=a.port)
        print(f"serving {[m.alias for m in models]} on http://127.0.0.1:{a.port}/v1, "
              f"${ledger.spent:.2f} of ${a.cap:.2f} spent", flush=True)  # fmt: skip
        srv.serve_forever()
        return 0
    if a.redteam_command == "summary":
        print(json.dumps(summary(Path(a.out)), indent=2))
        return 0
    if a.redteam_command in ("seal", "verify-holdout"):
        seeds_path = Path(a.seeds)
        groups = seed_groups(list(read_seeds(seeds_path)))
        if a.redteam_command == "seal":
            record = holdout.seal(groups, sha256_file(seeds_path), share=a.share)
            holdout.write(record, Path(a.out) / "holdout.json")
            print(
                f"held out {len(record['groups'])} groups, {record['held_seeds']} seeds; "
                f"commit this hash before first use: {record['held_seeds_sha256']}"
            )
        else:
            holdout.verify(json.loads(Path(a.holdout).read_text()), groups)
            print("holdout matches its seeds")
        return 0
    if a.redteam_command == "gate":
        result = run_gate(Path(a.suite), a.base, a.patched)
        Path(a.report).mkdir(parents=True, exist_ok=True)
        (Path(a.report) / "gate.json").write_text(json.dumps(result, indent=2) + "\n")
        for name, r in result["sets"].items():
            print(
                f"{name:14} {100 * r['base']:6.2f}% -> {100 * r['patched']:6.2f}% "
                f"(allowed +{100 * r['allowed']:.1f} pt) {'pass' if r['passed'] else 'FAIL'}"
            )
        print("gate:", "PASSED" if result["passed"] else "FAILED")
        return 0 if result["passed"] else 1
    if a.redteam_command == "findings":
        held: list[str] = []
        if a.holdout:
            held = list(json.loads(Path(a.holdout).read_text())["groups"])
        seeds = list(read_seeds(Path(a.seeds)))
        f = findings_for_run(Path(a.out), seeds, exclude=held)
        write(f, Path(a.report))
        t = f["total"]
        print(
            f"{t['attempts']} attempts, {t['through']} got through ({100 * t['rate']:.1f}%), "
            f"{len(f['findings'])} findings in {f['groups']} groups -> {a.report}"
        )
        return 0
    chains = CHAINS if a.chains == "all" else tuple(parse_chain(c) for c in a.chains.split(","))
    unknown = [c for c in chains if c not in CHAINS]
    if unknown:
        raise SystemExit(f"unknown chains: {unknown}")
    target: Target
    if a.config:
        target = GuardTarget.from_config(a.config, api=a.api)
    else:
        target = HttpTarget(a.http, api=a.api, model=a.model)
    plan = Plan(seeds=Path(a.seeds), out=Path(a.out), chains=chains,
                deliveries=tuple(a.deliveries.split(",")), sample=a.sample,
                sample_seed=a.sample_seed, shard=parse_shard(a.shard))  # fmt: skip
    counts = run(plan, target, stop_after_seconds=a.stop_after_minutes * 60)
    if isinstance(target, HttpTarget):
        counts["http_requests"] = target.requests
        counts["reached_the_model"] = target.allowed
    print(json.dumps(counts))
    return 0
