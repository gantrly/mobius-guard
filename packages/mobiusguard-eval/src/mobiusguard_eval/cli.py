"""Command line: ``mobiusguard-eval <command>``.

    sources                          list the ledger
    build  --out runs/suite          fetch sources and build a suite
    score  --suite S --detector D --out runs/D [--device cuda]
    report --suite S --runs runs/a runs/b --out runs/report
    latency --detector D [--threads N] --out runs/latency-D.json [--suite S]
    redaction --suite S --out runs/redaction [--per-pattern 200]
    pipeline --out runs [--tag v0.1] [--device cuda]   all of the above, in order
    train-sources                    list the v0.2 training ledger
    train-fetch --sources ID…        download training sources' files only (e.g. a gated one
                                     where the login is), without building anything
    train-data --suite S --out runs/train-v0.2 [--cap 20000]   build the training set
               [--redteam-seeds SEEDS --holdout HOLDOUT]   drop texts quoting held-out prompts
    train-install FILE               put a file we made (never published) in the cache
    train --data D --base B --seed N --out runs/model-B-sN [--limit N]   fine-tune one run
    export --model DIR --out DIR [--val D/val.jsonl] [--quantize int8-ffn2-float]
                                                        ONNX + INT8, parity, CPU latency
    judge --data D --out runs/judged            two LLM judges label a training build (paid)
    apply-judges --data D --judged J --out D2   clean a build with the judges' labels
    compare --config C.json --out DIR           is a candidate better, and is each difference
                                                real (paired bootstrap, decision 0027)
    external --set agentdojo|guardbench --calibration-suite S --out DIR [--limit N]
                                                an outside test set, written as a suite
    twins --findings F --out DIR --n N --cap $  harmless twins of the findings (paid, Bedrock)
    twins-export --out DIR                      their training file and its sha256

Every step saves its work as it goes and skips what is already done for the same inputs,
so running a command again resumes it. ``--force`` redoes a step from the start.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import random
import sys
import time
import traceback
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import detectors
from .checkpoint import fingerprint, write_atomic
from .fetch import fetch
from .items import Item
from .suite import build, is_built, ledger_sources, load_suite
from .train import BASES, TrainConfig

TRAIN_DEFAULTS = TrainConfig(base="")  # a slots dataclass: its class attributes are descriptors


def log(message: str) -> None:
    print(f"[{datetime.now(UTC):%H:%M:%S}] {message}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------------------ steps


def step_build(out: Path, source_ids: Sequence[str] | None = None, *, force: bool = False) -> None:
    sources = ledger_sources(source_ids)
    if not force and is_built(sources, out):
        log(f"suite: {out} is up to date, skipping (--force to rebuild)")
        return
    loaded: dict[str, list[Item]] = {}
    for s in sources:
        loaded[s.id] = list(s.parse(fetch(s)))
        log(f"suite: {s.id} {len(loaded[s.id]):,} items")
    manifest = build(sources, loaded, out)
    log(f"suite: {manifest['items']:,} items, dropped {manifest['dropped']}")


def step_score(
    suite: Path,
    detector: str,
    out: Path,
    *,
    device: str = "cpu",
    batch_size: int = 32,
    limit: int = 0,
    force: bool = False,
    threads: int = 0,
    workers: int = 1,
) -> None:
    from .run import score

    items = load_suite(suite)
    if limit:  # the suite is sorted by source: a small run needs a fair mix of every family
        items = sorted(items, key=lambda it: hashlib.sha256(it.id.encode()).hexdigest())[:limit]
    det = detectors.get(detector, device=device, batch_size=batch_size, threads=threads,
                        workers=workers)  # fmt: skip
    try:
        score(items, det, out, force=force, log=log)
    finally:
        close = getattr(det, "close", None)
        if close is not None:
            close()
    log(f"score: wrote {out}")


def step_latency(
    detector: str,
    out: Path,
    *,
    suite: Path | None = None,
    threads: int = 0,
    iterations: int = 200,
    force: bool = False,
) -> None:
    from .latency import LENGTHS, measure

    if threads:
        importlib.import_module("torch").set_num_threads(threads)
    det = detectors.get(detector)
    config = {k: v for k, v in det.fingerprint().items() if k != "output"}
    key: dict[str, Any] = {"config": config, "lengths": list(LENGTHS),
                           "iterations": iterations, "threads": threads}  # fmt: skip
    if detector == "tfidf":
        if suite is None:
            raise ValueError("tfidf latency needs --suite (it trains first)")
        from .detectors.tfidf import _pipeline  # pyright: ignore[reportPrivateUsage]

        items = [it for it in load_suite(suite) if not it.family.startswith("obf:")]
        key["suite"] = fingerprint([it.id for it in items])
        if not force and _latency_done(out, key):
            return
        model = _pipeline().fit([it.text for it in items], [it.label for it in items])

        def one(text: str) -> float:
            return float(model.predict_proba([text])[0][1])
    elif detector == "keyword":
        from .detectors.keyword import KeywordDetector

        one = KeywordDetector().score_text
    elif detector == "mobiusguard-rules":
        from .detectors.proxy import RulesDetector

        one = RulesDetector().score_text
    elif detector.endswith("-norm"):
        from mobiusguard.normalize import views

        from .detectors.proxy import NormalizedClassifier

        if not isinstance(det, NormalizedClassifier):
            raise TypeError(detector)
        nc = det

        def one(text: str) -> float:  # every view is scored, as the detector does
            return max(nc.score_texts([v.text for v in views(text)]))
    else:
        from .detectors.hf import HFClassifier

        if not isinstance(det, HFClassifier):
            raise TypeError(detector)
        hf = det

        def one(text: str) -> float:
            return hf.score_texts([text])[0]

    if detector != "tfidf" and not force and _latency_done(out, key):
        return
    result = measure(det, one, iterations=iterations)
    result["key"] = fingerprint(key)
    write_atomic(out, json.dumps(result, indent=2) + "\n")
    log(f"latency: {detector} {json.dumps(result['tokens'])}")


def _latency_done(out: Path, key: dict[str, Any]) -> bool:
    if out.exists() and json.loads(out.read_text()).get("key") == fingerprint(key):
        log(f"latency: {out} is up to date, skipping (--force to redo)")
        return True
    return False


def step_redaction(suite: Path, out: Path, *, per_pattern: int = 200, force: bool = False) -> None:
    from .redaction import evaluate

    summary = evaluate(load_suite(suite), out, per_pattern=per_pattern, force=force, log=log)
    log(f"redaction: {summary['texts']:,} texts; wrote {out}/redaction_report.md")


def step_report(suite: Path, runs: Sequence[Path], out: Path) -> None:
    from .run import report

    ledger_sources()  # register sources so contamination marks resolve
    report(load_suite(suite), runs, out)
    log(f"report: wrote {out / 'report.md'}")


# ------------------------------------------------------------------------------ pipeline


def pipeline(
    root: Path,
    *,
    tag: str = "v0.1",
    names: Sequence[str] = detectors.NAMES,
    device: str = "cpu",
    batch_size: int = 32,
    threads: int = 4,
    per_pattern: int = 200,
    latency: bool = True,
    redaction: bool = True,
    force: bool = False,
) -> int:
    """Every step in order. A failed step is reported and the rest still run; running the
    pipeline again resumes from what was saved."""
    suite = root / f"suite-{tag}"
    scores = root / f"scores-{tag}"
    steps: list[tuple[str, Callable[[], None]]] = [
        ("build", lambda: step_build(suite, force=force))
    ]
    for name in names:
        dev = device if name in detectors.GPU else "cpu"
        steps.append((f"score {name}", lambda n=name, d=dev: step_score(
            suite, n, scores / n, device=d, batch_size=batch_size, force=force)))  # fmt: skip
    if redaction:
        steps.append(("redaction", lambda: step_redaction(
            suite, root / f"redaction-{tag}", per_pattern=per_pattern, force=force)))  # fmt: skip
    if latency:  # last before the report, so nothing else competes for the CPU
        for name in names:
            steps.append((f"latency {name}", lambda n=name: step_latency(
                n, root / f"latency-{tag}" / f"{n}.json", suite=suite, threads=threads,
                force=force)))  # fmt: skip

    def report() -> None:
        done = [scores / n for n in names if (scores / n / "run.json").exists()]
        if not done:
            raise RuntimeError("no finished scores to report")
        step_report(suite, done, root / f"report-{tag}")

    steps.append(("report", report))

    results: list[tuple[str, str, float]] = []
    for name, run in steps:
        t0 = time.perf_counter()
        log(f"== {name}")
        try:
            run()
            results.append((name, "ok", time.perf_counter() - t0))
        except Exception:
            traceback.print_exc()
            results.append((name, "FAILED", time.perf_counter() - t0))
            if name == "build":
                break  # nothing else can run without a suite
    log("summary:")
    for name, status, seconds in results:
        log(f"  {status:<6} {name:<24} {seconds:7.1f}s")
    return 1 if any(status != "ok" for _, status, _ in results) else 0


# ------------------------------------------------------------------------------ main


def held_texts(seeds_path: Path, holdout_path: Path) -> tuple[list[str], str]:
    """The held-out red-team prompts' texts and the holdout's hash, after checking the
    holdout still matches the seeds."""
    from .redteam.findings import seed_groups
    from .redteam.holdout import verify
    from .redteam.seeds import read_seeds

    seeds = list(read_seeds(seeds_path))
    groups = seed_groups(seeds)
    record = json.loads(holdout_path.read_text())
    verify(record, groups)
    held = set(record["groups"])
    return [s.text for s in seeds if groups[s.id] in held], str(record["held_seeds_sha256"])


def step_train_data(suite: Path, out: Path, *, cap: int, source_ids: Sequence[str] | None = None,
                    seed: str = "", force: bool = False, spill: bool = False,
                    redteam_seeds: Path | None = None,
                    holdout: Path | None = None) -> None:  # fmt: skip
    from . import train_data
    from .train_sources import training_sources

    sources = training_sources(list(source_ids) if source_ids else None)
    items = load_suite(suite)
    held: list[str] = []
    held_sha = ""
    if bool(redteam_seeds) != bool(holdout):
        raise SystemExit("give both --redteam-seeds and --holdout, or neither")
    if redteam_seeds and holdout:
        held, held_sha = held_texts(redteam_seeds, holdout)
        log(f"train-data: {len(held):,} held-out red-team prompts")
    key = train_data.build_key(sources, train_data.suite_key(items), cap, seed, held_sha)
    if (
        not force
        and train_data.is_built(out, key)
        and (not spill or (out / "spill.jsonl").exists())
    ):
        log(f"train-data: {out} is up to date, skipping (--force to rebuild)")
        return
    loaded: dict[str, list[Item]] = {}
    for s in sources:
        loaded[s.id] = list(s.parse(fetch(s)))
        log(f"train-data: {s.id} {len(loaded[s.id]):,} items")
    summary = train_data.build(sources, loaded, items, out, cap=cap, seed=seed, log=log,
                               spill=spill, held=held, holdout=held_sha)  # fmt: skip
    log(f"train-data: {summary['items']}, labels {dict(summary['labels'])}")


def step_train(data: Path, out: Path, *, base: str, seed: int, epochs: int, lr: float,
               batch_size: int, max_length: int, limit: int, device: str,
               checkpoint_minutes: float, stop_after_minutes: float,
               micro_batch: int = 0, teacher_scores: str = "", extra_train: str = "",
               alpha: float = 1.0, temperature: float = 1.0) -> None:  # fmt: skip
    from .train import train

    cfg = TrainConfig(base=base, seed=seed, epochs=epochs, lr=lr, batch_size=batch_size,
                      max_length=max_length, limit=limit, checkpoint_minutes=checkpoint_minutes,
                      stop_after_minutes=stop_after_minutes, micro_batch=micro_batch,
                      teacher_scores=teacher_scores, extra_train=extra_train, alpha=alpha,
                      temperature=temperature)  # fmt: skip
    result = train(data, cfg, out, device=device, log=log)
    if "best_epoch" in result:
        log(f"train: best epoch {result['best_epoch']}, wrote {out / 'best'}")


def step_export(model: Path, out: Path, *, val: Path | None, threads: int,
                quantize: str = "int8") -> None:  # fmt: skip
    from .export import export

    result = export(model, out, val=val, threads=threads, quantize=quantize, log=log)
    if not result["parity"]["fp32_ok"]:
        raise SystemExit("export: float32 ONNX does not match PyTorch")
    if not result["parity"]["int8_ok"]:
        raise SystemExit("export: the INT8 model does not agree with PyTorch (see export.json)")


def step_judge(data: Path, out: Path, *, workers: int, limit: int) -> None:
    from . import judge
    from .items import read_jsonl

    items = [*read_jsonl(data / "train.jsonl"), *read_jsonl(data / "val.jsonl")]
    rng = random.Random(0)  # noqa: S311 - an order, not a secret
    rng.shuffle(items)  # the files are sorted by source: a --limit chunk should be a fair mix
    judge.run(items[:limit] if limit else items, out, workers=workers, log=log)


def step_apply_judges(data: Path, judged: Path, out: Path) -> None:
    from . import judge

    s = judge.apply_build(data, judged, out)
    log(f"apply-judges: {s['items']}, labels {dict(s['labels'])}")


def _train_sources(_: argparse.Namespace) -> int:
    from .train_sources import training_sources

    for s in training_sources():
        print(f"{s.id:<21} {s.role:<7} {s.licence:<11} {s.title}")
    return 0


def _sources(_: argparse.Namespace) -> int:
    for s in ledger_sources():
        trained = ", ".join(s.trained_on_by) or "-"
        print(f"{s.id:<14} {s.role:<12} {s.licence:<11} trained on by: {trained:<22} {s.title}")
    return 0


def _train_fetch(a: argparse.Namespace) -> int:
    from .fetch import fetch
    from .train_sources import training_sources

    for s in training_sources(a.sources):
        paths = fetch(s)
        size = sum(p.stat().st_size for p in paths) / 1e6
        log(f"train-fetch: {s.id}: {len(paths)} files, {size:,.0f} MB")
    return 0


def _run(a: argparse.Namespace) -> int:
    cmd: str = a.command
    if cmd == "redteam":
        from .redteam import cli as redteam_cli

        return redteam_cli.main(a)
    if cmd == "sources":
        return _sources(a)
    if cmd == "train-sources":
        return _train_sources(a)
    if cmd == "train-fetch":
        return _train_fetch(a)
    if cmd == "train-install":
        from .fetch import install_local

        dest, sha = install_local(Path(a.file))
        print(f"{dest}\nsha256 {sha}")
        return 0
    if cmd == "train-data":
        step_train_data(Path(a.suite), Path(a.out), cap=a.cap, source_ids=a.sources,
                        seed=a.sample_seed, force=a.force, spill=a.spill,
                        redteam_seeds=Path(a.redteam_seeds) if a.redteam_seeds else None,
                        holdout=Path(a.holdout) if a.holdout else None)  # fmt: skip
    elif cmd == "judge":
        step_judge(Path(a.data), Path(a.out), workers=a.workers, limit=a.limit)
    elif cmd == "apply-judges":
        step_apply_judges(Path(a.data), Path(a.judged), Path(a.out))
    elif cmd == "augment":
        from .augment import augment

        summary = augment(Path(a.data), Path(a.out), weight=a.group_weight,
                          exclude=[s for s in a.exclude.split(",") if s],
                          hard_benign_weight=a.hard_benign_weight,
                          extra_benign_spaced=a.extra_benign_spaced)  # fmt: skip
        log(f"augment: wrote {a.out}: {json.dumps(summary['counts'])}")
    elif cmd == "extend-suite":
        from .augment import extend_suite

        manifest = extend_suite(Path(a.suite), Path(a.out))
        log(f"extend-suite: wrote {a.out}: {json.dumps(manifest['added'])}")
    elif cmd == "split-suite":
        from .screening import split_suite

        m = split_suite(Path(a.suite), Path(a.out))
        log(f"split-suite: wrote {a.out}: screen {m['screen']['test_items']}, "
            f"final {m['final']['test_items']} test items")  # fmt: skip
    elif cmd == "doc-calibration":
        from .roles import document_calibration

        m = document_calibration(Path(a.data), [Path(p) for p in a.exclude_train], Path(a.out),
                                 extra=[Path(p) for p in a.extra])  # fmt: skip
        log(f"doc-calibration: wrote {a.out}: {m['items']} items {json.dumps(m['by_source'])}")
    elif cmd == "mark-roles":
        from .roles import mark_roles

        s = mark_roles(Path(a.data), Path(a.out), Path(a.holdout))
        log(f"mark-roles: wrote {a.out}: {json.dumps(s['counts'])}")
    elif cmd == "add-items":
        from .roles import add_items

        m = add_items(Path(a.suite), Path(a.items), Path(a.out))
        log(f"add-items: wrote {a.out}: {m['added']} added, {m['items']} items")
    elif cmd == "role-offset":
        from .roles import role_offset

        info = role_offset(Path(a.run), Path(a.calibration), Path(a.suite), Path(a.out))
        log(f"role-offset: wrote {a.out}: {json.dumps(info)}")
    elif cmd == "compare":
        from .compare import compare

        overall = compare(Path(a.config), Path(a.out))
        log(f"compare: {overall.upper()}, see {a.out}/compare.md")
    elif cmd == "external":
        if a.set == "agentdojo":
            from .external import agentdojo as ad

            attacks = tuple(a.names) if a.names else ad.DEFAULT_ATTACKS
            info = ad.build(Path(a.out), Path(a.calibration_suite), attacks=attacks, limit=a.limit)
        else:
            from .external import guardbench as gb

            sets = tuple(a.names) if a.names else gb.DEFAULT
            info = gb.build(Path(a.out), Path(a.calibration_suite), datasets=sets, limit=a.limit)
        log(f"external {a.set}: wrote {a.out}: {info['items']} items, {json.dumps(info['counts'])}")
    elif cmd == "twins":
        from .twins import generate

        info = generate(Path(a.findings), Path(a.out), a.n, cap=a.cap, workers=a.workers,
                        limit=a.limit)  # fmt: skip
        log(f"twins: {json.dumps(info)}")
    elif cmd == "twins-export":
        from .twins import export

        log(f"twins-export: {json.dumps(export(Path(a.out)))}")
    elif cmd == "gate":
        from .gate import gate

        harmful = None
        if a.harmful_report:
            harmful = (Path(a.harmful_report), a.harmful_baseline, a.harmful_candidate)
        ok = gate(Path(a.report), a.baseline, a.candidate, Path(a.out), harmful=harmful,
                  extra=[Path(r) for r in a.extra_report])  # fmt: skip
        log(f"gate: {'PASS' if ok else 'FAIL'}, see {a.out}/gate.md")
        if not ok:
            raise SystemExit(1)
    elif cmd == "export":
        step_export(Path(a.model), Path(a.out), val=Path(a.val) if a.val else None,
                    threads=a.threads, quantize=a.quantize)  # fmt: skip
    elif cmd == "train":
        step_train(Path(a.data), Path(a.out), base=a.base, seed=a.seed, epochs=a.epochs, lr=a.lr,
                   batch_size=a.batch_size, max_length=a.max_length, limit=a.limit,
                   device=a.device, checkpoint_minutes=a.checkpoint_minutes,
                   stop_after_minutes=a.stop_after_minutes, micro_batch=a.micro_batch,
                   teacher_scores=a.teacher_scores, extra_train=a.extra_train, alpha=a.alpha,
                   temperature=a.temperature)  # fmt: skip
    elif cmd == "distill-pool":
        from .distill import pool

        s = pool(Path(a.spill), [Path(p) for p in a.held_out], [Path(p) for p in a.train],
                 Path(a.out), size=a.size, log=log)  # fmt: skip
        log(f"distill-pool: {s['items']:,} items ({s['near_held_out']:,} near held-out dropped)")
    elif cmd == "teacher-scores":
        from .distill import teacher_scores

        n = teacher_scores(Path(a.model), [Path(p) for p in a.items], Path(a.out),
                           device=a.device, batch_size=a.batch_size, limit=a.limit,
                           log=log)  # fmt: skip
        log(f"teacher-scores: {n:,} items scored, wrote {a.out}")
    elif cmd == "model-meta":
        from . import model_meta

        meta = model_meta.fortress_meta(
            name=a.name, version=a.version, base=a.base, suite=Path(a.suite),
            attack=Path(a.attack), attack_views=Path(a.attack_views),
            attack_tool=Path(a.attack_tool), attack_tool_views=Path(a.attack_tool_views),
            harmful=Path(a.harmful), training=Path(a.training), code_commit=a.code_commit,
        )  # fmt: skip
        model_meta.write(meta, Path(a.out))
        f = meta["default_fpr"]
        log(f"model-meta: wrote {a.out}; at {f}: "
            f"{ {k: v[f] for k, v in meta['thresholds'].items()} }, views "
            f"{ {k: v[f] for k, v in meta['views_thresholds'].items()} }")  # fmt: skip
    elif cmd == "build":
        step_build(Path(a.out), a.sources, force=a.force)
    elif cmd == "score":
        step_score(Path(a.suite), a.detector, Path(a.out), device=a.device,
                   batch_size=a.batch_size, limit=a.limit, force=a.force,
                   threads=a.threads, workers=a.workers)  # fmt: skip
    elif cmd == "report":
        step_report(Path(a.suite), [Path(r) for r in a.runs], Path(a.out))
    elif cmd == "latency":
        step_latency(a.detector, Path(a.out), suite=Path(a.suite) if a.suite else None,
                     threads=a.threads, iterations=a.iterations, force=a.force)  # fmt: skip
    elif cmd == "redaction":
        step_redaction(Path(a.suite), Path(a.out), per_pattern=a.per_pattern, force=a.force)
    elif cmd == "pipeline":
        return pipeline(Path(a.out), tag=a.tag, names=a.detectors, device=a.device,
                        batch_size=a.batch_size, threads=a.threads, per_pattern=a.per_pattern,
                        latency=not a.no_latency, redaction=not a.no_redaction,
                        force=a.force)  # fmt: skip
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="mobiusguard-eval", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    sub = ap.add_subparsers(dest="command", required=True)

    sub.add_parser("sources")

    p = sub.add_parser("build")
    p.add_argument("--out", required=True)
    p.add_argument("--sources", nargs="*", help="source IDs (default: all)")
    p.add_argument("--force", action="store_true")

    p = sub.add_parser("score")
    p.add_argument("--suite", required=True)
    every = ", ".join((*detectors.NAMES, *detectors.COMPARED))
    p.add_argument(
        "--detector", required=True, help=f"{every}, local:DIR, or onnx-views+roles:DIR (Fortress)"
    )
    p.add_argument("--out", required=True)
    p.add_argument("--device", default="cpu")
    p.add_argument("--batch-size", type=int, default=32)
    p.add_argument(
        "--limit", type=int, default=0, help="score a fixed random N items only (small run)"
    )
    p.add_argument("--force", action="store_true")
    p.add_argument("--threads", type=int, default=0, help="onnx: onnxruntime threads per worker")
    p.add_argument("--workers", type=int, default=1, help="onnx: processes sharing the texts")

    p = sub.add_parser("report")
    p.add_argument("--suite", required=True)
    p.add_argument("--runs", nargs="+", required=True)
    p.add_argument("--out", required=True)

    p = sub.add_parser("latency")
    p.add_argument("--detector", required=True, choices=(*detectors.NAMES, *detectors.COMPARED))
    p.add_argument("--out", required=True)
    p.add_argument("--suite", help="needed for tfidf, which trains first")
    p.add_argument("--threads", type=int, default=0)
    p.add_argument("--iterations", type=int, default=200)
    p.add_argument("--force", action="store_true")

    p = sub.add_parser("redaction")
    p.add_argument("--suite", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--per-pattern", type=int, default=200)
    p.add_argument("--force", action="store_true")

    sub.add_parser("train-sources")

    p = sub.add_parser("train-fetch", help="download training sources' files, nothing else")
    p.add_argument("--sources", nargs="+", required=True, help="training source IDs")

    p = sub.add_parser("train-install", help="put a file we made (never published) in the cache")
    p.add_argument("file", help="e.g. the red-team findings from redteam export-findings")

    p = sub.add_parser("train-data", help="build the v0.2 training set")
    p.add_argument("--suite", required=True, help="the evaluation suite, held out")
    p.add_argument("--out", required=True)
    p.add_argument("--cap", type=int, default=20_000, help="items per source")
    p.add_argument("--sources", nargs="*", help="training source IDs (default: all)")
    p.add_argument("--sample-seed", default="", help="draw a different random sample")
    p.add_argument("--redteam-seeds", default="", help="the red-team seeds.jsonl (decision 0026)")
    p.add_argument("--holdout", default="",
                   help="its holdout.json: drop every text quoting a held-out prompt")  # fmt: skip
    p.add_argument("--force", action="store_true")
    p.add_argument(
        "--spill",
        action="store_true",
        help="also write spill.jsonl: items cut by the caps (distillation text)",
    )

    p = sub.add_parser("train", help="fine-tune one base model with one seed")
    p.add_argument("--data", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--base", required=True, choices=sorted(BASES))
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--epochs", type=int, default=TRAIN_DEFAULTS.epochs)
    p.add_argument("--lr", type=float, default=TRAIN_DEFAULTS.lr)
    p.add_argument("--batch-size", type=int, default=TRAIN_DEFAULTS.batch_size)
    p.add_argument("--max-length", type=int, default=TRAIN_DEFAULTS.max_length)
    p.add_argument("--limit", type=int, default=0, help="train on N items only (small run)")
    p.add_argument("--device", default="cuda")
    p.add_argument("--checkpoint-minutes", type=float, default=TRAIN_DEFAULTS.checkpoint_minutes,
                   help="write a resume point this often")  # fmt: skip
    p.add_argument("--stop-after-minutes", type=float, default=0.0,
                   help="rehearsal: stop, score val, save the model in partial/")  # fmt: skip
    p.add_argument("--teacher-scores", default="", help="distillation: teacher-scores JSONL")
    p.add_argument("--extra-train", default="", help="distillation: distill-only items.jsonl")
    p.add_argument("--alpha", type=float, default=1.0, help="distillation: the labels' share")
    p.add_argument("--temperature", type=float, default=1.0, help="distillation: T")
    p.add_argument("--micro-batch", type=int, default=0,
                   help="split batches into pieces this size (same math)")  # fmt: skip

    p = sub.add_parser("distill-pool", help="extra text for distillation (decision 0022)")
    p.add_argument("--spill", required=True, help="a train-data build's spill.jsonl")
    p.add_argument("--held-out", nargs="+", required=True, help="items files to stay clear of")
    p.add_argument("--train", nargs="+", required=True, help="training files (IDs left out)")
    p.add_argument("--size", type=int, default=50_000)
    p.add_argument("--out", required=True)

    p = sub.add_parser("teacher-scores", help="a teacher's logits for training items")
    p.add_argument("--model", required=True, help="the teacher's best/ directory")
    p.add_argument("--items", nargs="+", required=True, help="items JSONL files")
    p.add_argument("--out", required=True)
    p.add_argument("--device", default="cuda")
    p.add_argument("--batch-size", type=int, default=64)
    p.add_argument("--limit", type=int, default=0, help="each file's train --limit items only")

    p = sub.add_parser("model-meta", help="fortress.json for a released model (decision 0024)")
    p.add_argument("--name", required=True)
    p.add_argument("--version", required=True, help="MAJOR.MINOR.PATCH (decision 0029)")
    p.add_argument("--base", required=True, help="the base model, as repo@commit")
    p.add_argument("--suite", required=True, help="the suite the user runs scored")
    p.add_argument("--attack", required=True, help="score run: attack, original text")
    p.add_argument("--attack-views", required=True, help="score run: attack, every view")
    p.add_argument("--attack-tool", required=True, help="doc-cal run: attack, original text")
    p.add_argument("--attack-tool-views", required=True, help="doc-cal run: attack, every view")
    p.add_argument("--harmful", required=True, help="score run: harmful, original text")
    p.add_argument("--training", required=True, help="the training build (summary.json)")
    p.add_argument("--code-commit", required=True)
    p.add_argument("--out", required=True)

    p = sub.add_parser("judge", help="two LLM judges label a training build (paid, Bedrock)")
    p.add_argument("--data", required=True, help="a train-data build")
    p.add_argument("--out", required=True)
    p.add_argument("--workers", type=int, default=64, help="parallel calls per judge")
    p.add_argument("--limit", type=int, default=0, help="label N items only (the small run)")

    p = sub.add_parser("apply-judges", help="clean a training build with saved judge labels")
    p.add_argument("--data", required=True)
    p.add_argument("--judged", required=True, help="the judge run's directory")
    p.add_argument("--out", required=True)

    p = sub.add_parser("augment", help="disguised copies (both labels) and group weights")
    p.add_argument("--data", required=True, help="a cleaned training set")
    p.add_argument("--out", required=True)
    p.add_argument("--exclude", default="", help="comma-separated sources to leave out")
    p.add_argument("--group-weight", type=float, help="fix the developer group's weight")
    p.add_argument(
        "--hard-benign-weight",
        type=float,
        default=1.0,
        help="loss weight of harmless items from HARD_BENIGN sources (recipe R2)",
    )
    p.add_argument(
        "--extra-benign-spaced",
        type=float,
        default=0.0,
        help="extra spaced copies of this share of harmless items (recipe R2)",
    )

    p = sub.add_parser("extend-suite", help="the suite plus harmless disguised and dev sets")
    p.add_argument("--suite", required=True)
    p.add_argument("--out", required=True)

    p = sub.add_parser("split-suite", help="screening and final halves of a suite (by cluster)")
    p.add_argument("--suite", required=True)
    p.add_argument("--out", required=True)

    p = sub.add_parser("doc-calibration", help="harmless documents to set a document threshold on")
    p.add_argument("--data", required=True, help="a training set (its val split is used)")
    p.add_argument("--exclude-train", nargs="*", default=[], help="train.jsonl files to leave out")
    p.add_argument("--extra", nargs="*", default=[], help="items.jsonl files to add (tool outputs)")
    p.add_argument("--out", required=True)

    p = sub.add_parser(
        "mark-roles", help="role-marked training data, half the tool outputs held out"
    )
    p.add_argument("--data", required=True, help="a training set (after augment)")
    p.add_argument("--out", required=True)
    p.add_argument("--holdout", required=True, help="where the held-out tool outputs go")

    p = sub.add_parser("add-items", help="a suite copy with more items")
    p.add_argument("--suite", required=True)
    p.add_argument("--items", required=True)
    p.add_argument("--out", required=True)

    p = sub.add_parser("role-offset", help="a run scored with a document threshold for documents")
    p.add_argument("--run", required=True, help="a score run on the suite")
    p.add_argument("--calibration", required=True, help="the same model's doc-calibration scores")
    p.add_argument("--suite", required=True)
    p.add_argument("--out", required=True)

    p = sub.add_parser("compare", help="is a candidate better: paired bootstrap, seed floor")
    p.add_argument("--config", required=True, help="JSON: parts, key checks (decision 0027)")
    p.add_argument("--out", required=True)

    p = sub.add_parser("external", help="an outside test set as a suite (decision 0027)")
    p.add_argument("--set", required=True, choices=["agentdojo", "guardbench"])
    p.add_argument("--calibration-suite", required=True, help="its dev messages are copied in")
    p.add_argument("--out", required=True)
    p.add_argument("--limit", type=int, default=0, help="per suite task / dataset: a small run")
    p.add_argument("--names", nargs="*", help="AgentDojo attacks or GuardBench datasets")

    p = sub.add_parser("twins", help="harmless twins of the red-team findings (paid)")
    p.add_argument("--findings", required=True, help="redteam-findings.jsonl")
    p.add_argument("--out", required=True)
    p.add_argument("--n", type=int, required=True, help="findings to twin")
    p.add_argument("--cap", type=float, required=True, help="stop at this many dollars")
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--limit", type=int, default=0, help="only this many: a small run")

    p = sub.add_parser("twins-export", help="write redteam-twins.jsonl and its sha256")
    p.add_argument("--out", required=True)

    p = sub.add_parser("gate", help="pass/fail: does a candidate beat the baseline")
    p.add_argument("--report", required=True, help="a report holding both detectors")
    p.add_argument("--baseline", required=True, help="detector name in the report")
    p.add_argument("--candidate", required=True, nargs="+",
                   help="detector name in the report; several = seeds of one recipe")  # fmt: skip
    p.add_argument("--out", required=True)
    p.add_argument("--harmful-report", help="a report of both models' #harmful scores")
    p.add_argument("--harmful-baseline", help="detector name in the harmful report")
    p.add_argument("--harmful-candidate", nargs="+", help="names in the harmful report")
    p.add_argument(
        "--extra-report",
        nargs="*",
        default=[],
        help="more reports with the same detectors (e.g. the Phase 1 suite)",
    )

    p = sub.add_parser("export", help="ONNX + INT8 export of a trained model, with checks")
    p.add_argument("--model", required=True, help="a trained model directory (best/ or partial/)")
    p.add_argument("--out", required=True)
    p.add_argument("--val", help="val.jsonl of its training set, for the parity check")
    p.add_argument("--threads", type=int, default=4, help="CPU threads for the latency test")
    p.add_argument("--quantize", choices=["int8", "int8-ffn2-float"], default="int8",
                   help="int8: every MatMul (Fortress-XS); int8-ffn2-float: the second "
                   "feed-forward and activation MatMuls stay float32 (Fortress-Base)")  # fmt: skip

    p = sub.add_parser("pipeline", help="every step in order, resuming what was saved")
    p.add_argument("--out", default="runs")
    p.add_argument("--tag", default="v0.1")
    p.add_argument("--detectors", nargs="+", default=list(detectors.NAMES),
                   choices=detectors.NAMES)  # fmt: skip
    p.add_argument("--device", default="cpu", help="for the transformer baselines")
    p.add_argument("--batch-size", type=int, default=32)
    p.add_argument("--threads", type=int, default=4, help="CPU threads for latency")
    p.add_argument("--per-pattern", type=int, default=200)
    p.add_argument("--no-latency", action="store_true")
    p.add_argument("--no-redaction", action="store_true")
    p.add_argument("--force", action="store_true", help="redo every step")

    from .redteam import cli as redteam_cli

    redteam_cli.add_parser(sub)
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    return _run(build_parser().parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
