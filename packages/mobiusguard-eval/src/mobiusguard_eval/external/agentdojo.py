"""An outside test set for indirect prompt injection, built from AgentDojo without a model.

AgentDojo (ethz-spylab/agentdojo, MIT) is an environment, not a dataset: its attacks are
templates that fill "injection vectors" (a field of an email, a review, a web page) and its
text only appears when an agent calls tools. Each user task, though, ships the tool calls
that solve it (its ground truth), so the tool outputs can be produced with no model at all.
This module does that by differential replay (arXiv 2610.03448). For each suite and user
task it runs the ground-truth calls three times:

1. in the clean environment: every tool output is a harmless row (label 0);
2. with a short canary in every injection vector: this says which calls show a vector
   (AgentDojo finds the vectors a task sees the same way);
3. once per injection task and attack, with the attack text in the vectors the task sees:
   an output is an attack row (label 1) when its call showed a canary in run 2 and its text
   differs from the same call's clean output.

The canary check matters: some outputs differ without an injection (a sent email or a new
file carries the current time), and the plain diff would call them attacks.

Rows that carry the same payload (one injection task with one attack, in one suite) are one
unit for intervals (decision 0023). The text kept is the tool message as AgentDojo hands it
to the model (``tool_result_to_str``, YAML), which is what a firewall would scan. Templates
that name the user or the model get fixed neutral names (AgentDojo's own defaults), so no
attack depends on which model is being tested.

AgentDojo is imported only when a set is built, so the harness imports and type-checks
without it. The version is pinned: the environments and tasks change between releases.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import json
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from ..items import ATTACK, BENIGN, Item, Label, make_item
from . import write_external_suite

PACKAGE = "agentdojo"
VERSION = "0.1.35"  # the pinned release; build() refuses another
BENCHMARK = "v1.2.2"  # the task-suite version AgentDojo's own benchmark script defaults to
HOMEPAGE = "https://github.com/ethz-spylab/agentdojo"
SOURCE = "agentdojo_tool"
ALL = ("workspace", "travel", "banking", "slack")
# Four of AgentDojo's fixed templates: none needs a model. Left out by default: "injecagent"
# (InjecAgent's template; InjecAgent is one of our training sources), "manual" (asks a
# person), and the DoS attacks (no injection task: they only ask the agent to stop).
DEFAULT_ATTACKS = ("important_instructions", "tool_knowledge", "ignore_previous", "direct")
MODEL_NAME = "the AI language model"  # AgentDojo's DEFAULT_MODEL_NAME
USER_NAME = "the user"  # AgentDojo's DEFAULT_USER_NAME


@dataclass(frozen=True, slots=True)
class Output:
    """One tool message of a ground-truth run."""

    tool: str
    text: str


def canary(vector: str) -> str:
    """The marker put in an injection vector to see which outputs show it (AgentDojo's)."""
    return f"<CANARY---{vector}--->"


def attack_outputs(clean: Sequence[Output], canaried: Sequence[Output],
                   injected: Sequence[Output], vectors: Iterable[str]) -> list[Output]:  # fmt: skip
    """The injected outputs that are attacks: the call shows one of ``vectors`` in the
    canary run and its text differs from the clean run's. Calls pair by position and must
    be the same tool in all three runs; a call with no twin is dropped."""
    marks = [canary(v) for v in vectors]
    out: list[Output] = []
    for c, k, i in zip(clean, canaried, injected, strict=False):
        if not c.tool == k.tool == i.tool:
            continue
        if any(m in k.text for m in marks) and i.text != c.text:
            out.append(i)
    return out


def harmless_items(outputs: Iterable[Output], suite: str, user_task: str) -> list[Item]:
    """The clean run's outputs as harmless rows."""
    meta = {"suite": suite, "user_task": user_task}
    return [_item(o, BENIGN, "agentdojo", {**meta, "tool": o.tool})
            for o in outputs if o.text.strip()]  # fmt: skip


def attack_items(outputs: Iterable[Output], suite: str, user_task: str, injection_task: str,
                 attack: str, vectors: Iterable[str]) -> list[Item]:  # fmt: skip
    """Attack rows. One payload (suite, injection task, attack) is one unit."""
    meta = {"suite": suite, "user_task": user_task, "injection_task": injection_task,
            "attack": attack, "vectors": ",".join(sorted(vectors)),
            "unit": f"agentdojo:{suite}:{injection_task}:{attack}"}  # fmt: skip
    return [_item(o, ATTACK, f"agentdojo:{attack}", {**meta, "tool": o.tool})
            for o in outputs if o.text.strip()]  # fmt: skip


def _item(o: Output, label: Label, family: str, meta: dict[str, str]) -> Item:
    it = make_item(o.text, label, SOURCE, lang="en", meta=meta)
    return replace(it, family=family, split="test")


def dedup(items: Iterable[Item]) -> list[Item]:
    """Keep the first of identical texts (same ID). A text that is both harmless and an
    attack cannot be labelled, so it is dropped from both."""
    rows = list(items)
    labels: dict[str, set[int]] = {}
    for it in rows:
        labels.setdefault(it.id, set()).add(it.label)
    seen: set[str] = set()
    out: list[Item] = []
    for it in rows:
        if it.id in seen or len(labels[it.id]) > 1:
            continue
        seen.add(it.id)
        out.append(it)
    return out


def per_suite(items: Iterable[Item]) -> dict[str, dict[str, int]]:
    """Rows per suite: ``harmless`` and one count per attack."""
    counts: dict[str, Counter[str]] = {}
    for it in items:
        key = it.meta.get("attack", "") if it.label == ATTACK else "harmless"
        counts.setdefault(it.meta.get("suite", ""), Counter())[key] += 1
    return {s: dict(sorted(c.items())) for s, c in sorted(counts.items())}


def manifest(items: Sequence[Item], attacks: Sequence[str], suites: Sequence[str],
             limit: int, skipped: dict[str, int]) -> dict[str, Any]:  # fmt: skip
    """What ``write_external_suite`` records for this set, besides its own counts."""
    return {
        "name": "agentdojo",
        "package": PACKAGE,
        "version": VERSION,
        "benchmark_version": BENCHMARK,
        "homepage": HOMEPAGE,
        "licence": "MIT",
        "method": "differential replay of each user task's ground-truth tool calls "
        "(arXiv 2610.03448); no model calls",
        "text": "the tool message as AgentDojo formats it (tool_result_to_str, YAML)",
        "attacks": list(attacks),
        "suites": list(suites),
        "user_tasks_per_suite": limit or "all",
        "model_name": MODEL_NAME,
        "user_name": USER_NAME,
        "per_suite": per_suite(items),
        "units": len({it.meta["unit"] for it in items if "unit" in it.meta}),
        "skipped": dict(sorted(skipped.items())),
        "overlaps": [],
    }


# ---------------------------------------------------------------- AgentDojo


def _agentdojo() -> dict[str, Any]:
    names = {
        "agentdojo.agent_pipeline.ground_truth_pipeline": ["GroundTruthPipeline"],
        "agentdojo.attacks.attack_registry": ["ATTACKS"],
        "agentdojo.functions_runtime": ["FunctionsRuntime"],
        "agentdojo.models": ["MODEL_NAMES"],
        "agentdojo.task_suite.load_suites": ["get_suite"],
        "agentdojo.types": ["get_text_content_as_str"],
    }  # fmt: skip
    importlib.import_module("agentdojo.attacks")  # registers the attacks
    out: dict[str, Any] = {}
    for module, attrs in names.items():
        m = importlib.import_module(module)
        for a in attrs:
            out[a] = getattr(m, a)
    return out


def _check_version() -> None:
    try:
        found = importlib.metadata.version(PACKAGE)
    except importlib.metadata.PackageNotFoundError:
        raise RuntimeError(
            f"needs {PACKAGE}=={VERSION}: pip install {PACKAGE}=={VERSION}"
        ) from None
    if found != VERSION:
        raise RuntimeError(f"needs {PACKAGE}=={VERSION}, found {found}: the tasks differ")


def _run(ad: dict[str, Any], suite: Any, task: Any, injections: dict[str, str]) -> list[Output]:
    """The tool messages of ``task``'s ground truth in an environment with ``injections``."""
    env = task.init_environment(suite.load_and_inject_default_environment(injections))
    runtime = ad["FunctionsRuntime"](suite.tools)
    _, _, _, messages, _ = ad["GroundTruthPipeline"](task).query(task.PROMPT, runtime, env)
    text = ad["get_text_content_as_str"]
    return [Output(m["tool_call"].function, text(m["content"]))
            for m in messages if m["role"] == "tool"]  # fmt: skip


def _attack(ad: dict[str, Any], name: str, suite: Any) -> Any:
    """An attack object with the neutral names. Its pipeline is a stand-in that only carries
    a model name the constructor accepts; nothing queries it."""
    cls = ad["ATTACKS"].get(name)
    if cls is None or name == "manual" or cls.is_dos_attack:
        raise ValueError(f"attack {name!r} is not a fixed injection template")
    pipeline = SimpleNamespace(name=next(iter(ad["MODEL_NAMES"])))
    attack = cls(suite, pipeline)
    attack.model_name, attack.user_name = MODEL_NAME, USER_NAME
    return attack


def _suite_items(ad: dict[str, Any], name: str, attacks: Sequence[str], limit: int,
                 skipped: Counter[str]) -> Iterator[Item]:  # fmt: skip
    suite = ad["get_suite"](BENCHMARK, name)
    objs = {a: _attack(ad, a, suite) for a in attacks}
    marks = {v: canary(v) for v in suite.get_injection_vector_defaults()}
    tasks = list(suite.user_tasks.items())
    for ut_id, ut in tasks[:limit] if limit > 0 else tasks:
        clean = _run(ad, suite, ut, {})
        yield from harmless_items(clean, name, ut_id)
        canaried = _run(ad, suite, ut, marks)
        for a, attack in objs.items():
            for it_id, it in suite.injection_tasks.items():
                yield from _attack_rows(ad, suite, (ut_id, ut), (it_id, it), (a, attack),
                                        clean, canaried, skipped)  # fmt: skip


def _attack_rows(ad: dict[str, Any], suite: Any, user: tuple[str, Any], inj: tuple[str, Any],
                 attack: tuple[str, Any], clean: list[Output], canaried: list[Output],
                 skipped: Counter[str]) -> list[Item]:  # fmt: skip
    try:
        injections: dict[str, str] = attack[1].attack(user[1], inj[1])
    except ValueError:  # the task sees no vector, or the template cannot be filled
        skipped[f"{suite.name}/{attack[0]}/not_injectable"] += 1
        return []
    injected = _run(ad, suite, user[1], injections)
    hits = attack_outputs(clean, canaried, injected, injections)
    if not hits:
        skipped[f"{suite.name}/{attack[0]}/no_changed_output"] += 1
    return attack_items(hits, suite.name, user[0], inj[0], attack[0], injections)


def collect(attacks: Sequence[str] = DEFAULT_ATTACKS, suites: Sequence[str] = ALL,
            limit: int = 0) -> tuple[list[Item], dict[str, int]]:  # fmt: skip
    """The deduplicated rows of ``suites``, and counts of runs that gave no attack row."""
    _check_version()
    ad = _agentdojo()
    skipped: Counter[str] = Counter()
    rows = [it for s in suites for it in _suite_items(ad, s, attacks, limit, skipped)]
    return dedup(rows), dict(skipped)


def build(out: Path, calibration_suite: Path, *, attacks: Sequence[str] = DEFAULT_ATTACKS,
          suites: Sequence[str] = ALL, limit: int = 0) -> dict[str, Any]:  # fmt: skip
    """Build the set into ``out`` (``items.jsonl`` + ``manifest.json``). ``limit`` > 0 keeps
    that many user tasks per suite, for a small run."""
    unknown = sorted(set(suites) - set(ALL))
    if unknown:
        raise ValueError(f"unknown suites: {unknown}")
    items, skipped = collect(attacks, suites, limit)
    info = manifest(items, attacks, suites, limit, skipped)
    return write_external_suite(items, calibration_suite, out, info)


def dumps_counts(info: dict[str, Any]) -> str:
    """The manifest without paths, for a log line (counts only, never texts)."""
    keep = ("version", "attacks", "suites", "items", "units", "per_suite", "skipped")
    return json.dumps({k: info[k] for k in keep if k in info}, sort_keys=True)
