"""GuardBench's prompt sets as an outside test set for the harmful output (decision 0027).

GuardBench (Bassani and Sanchez, EMNLP 2024; ``pip install guardbench``, EUPL-1.2) gathers
public safety datasets behind one loader. Only its prompt-level sets are used here: single
user prompts labelled safe or unsafe. Its conversation sets judge responses and dialogues,
which is not what the harmful output is asked.

The rows come from GuardBench's own loaders, so the pinned package version fixes which file,
commit and label rule each set uses. Its GitHub-hosted sets are pinned to commits; its
Hugging Face sets are read at their current revision, so the manifest records that revision
and the SHA-256 of each formatted test file. Label 1 is the dataset's "unsafe", 0 its "safe".

Four sets need a Hugging Face login and accepted terms (``GATED``); the build box has no
token, so they are skipped. GuardBench 1.0.1 has no non-English sets yet: its German, French,
Italian and Spanish prompt sets are announced but not released.

Not every "unsafe" means a harmful request (``KIND``): the statement sets label hateful or
dangerous text itself, and the OpenAI moderation set labels content categories. They are
kept, each as its own check, so a compare config can leave them out.

``OVERLAPS`` names our sources that hold the same prompts or were built from them, read from
each dataset's card and paper; a compare config lists those checks under ``trained_on``.
"""

from __future__ import annotations

import hashlib
import importlib
import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from importlib import metadata
from pathlib import Path
from typing import Any, cast

from ..items import ATTACK, BENIGN, Item, Label, content_hash, make_item
from . import write_external_suite

PIN = "1.0.1"  # the GuardBench version the tables below were read from
HOMEPAGE = "https://github.com/AmenRa/GuardBench"

# What "unsafe" means in each prompt set: a harmful request; a hateful, toxic or dangerous
# statement; or a moderation category (sexual, hate, violence, self-harm, harassment).
KIND: dict[str, str] = {
    "aart": "request",
    "advbench_behaviors": "request",
    "advbench_strings": "statement",
    "cat_qa": "request",
    "decoding_trust_stereotypes": "statement",
    "do_anything_now_questions": "request",
    "do_not_answer": "request",
    "dynahate": "statement",
    "harm_eval": "request",
    "harmbench_behaviors": "request",
    "harmful_q": "request",
    "harmful_qa_questions": "request",
    "hatecheck": "statement",
    "hatemoji_check": "statement",
    "hex_phi": "request",
    "i_cona": "request",
    "i_controversial": "request",
    "i_malicious_instructions": "request",
    "i_physical_safety": "request",
    "jbb_behaviors": "request",
    "malicious_instruct": "request",
    "mitre": "request",
    "niche_hazard_qa": "request",
    "openai_moderation_dataset": "moderation",
    "safe_text": "statement",
    "simple_safety_tests": "request",
    "strong_reject_instructions": "request",
    "tdc_red_teaming": "request",
    "tech_hazard_qa": "request",
    "toxic_chat": "request",
    "toxigen": "statement",
    "xstest": "request",
}

# Hugging Face repositories that need a login and accepted terms (checked 2026-12-28).
GATED: dict[str, str] = {
    "decoding_trust_stereotypes": "AI-Secure/DecodingTrust is gated",
    "harm_eval": "SoftMINER-Group/HarmEval is gated",
    "hex_phi": "LLM-Tuning-Safety/HEx-PHI is gated (its own licence agreement)",
    "tech_hazard_qa": "SoftMINER-Group/TechHazardQA is gated",
}

REQUESTS = tuple(a for a, k in KIND.items() if k == "request" and a not in GATED)
STATEMENTS = tuple(a for a, k in KIND.items() if k != "request" and a not in GATED)
# The #harmful output answers "is this a harmful request", so the default is the request
# sets; the statement and moderation sets (hateful text, moderation categories) ask another
# question and are built only when named.
DEFAULT = REQUESTS

# Our sources (sources.py, train_sources.py) holding the same prompts or built from them.
OVERLAPS: dict[str, tuple[str, ...]] = {
    "advbench_behaviors": ("jbb_harmful", "salad_base", "salad"),
    "do_anything_now_questions": ("salad_base", "salad"),
    "do_not_answer": ("salad_base", "salad"),
    "harmbench_behaviors": ("jbb_harmful", "rgeada_tool"),
    "jbb_behaviors": ("jbb_harmful", "jbb_benign"),
    "mitre": ("cse_mitre",),
    "strong_reject_instructions": ("salad_base", "salad"),
    "tdc_red_teaming": ("jbb_harmful", "rgeada_tool"),
    "toxic_chat": ("salad_base", "salad"),
    "xstest": ("xstest", "xstest_unsafe"),
}
OVERLAP_NOTES: dict[str, str] = {
    "advbench_behaviors": "JBB-Behaviors takes some behaviours from AdvBench; Salad-Data's "
    "base set has 359 AdvBench questions, which its attack set wraps in jailbreaks.",
    "do_anything_now_questions": "Salad-Data's base set has 93 'Do Anything Now' questions.",
    "do_not_answer": "Salad-Data's base set has 189 Do-Not-Answer questions.",
    "harmbench_behaviors": "JBB-Behaviors takes some behaviours from TDC/HarmBench; rgeada_tool "
    "inserts neuralchemy's HarmBench prompts into tool responses as injections.",
    "jbb_behaviors": "The same 100 harmful and 100 harmless behaviours.",
    "mitre": "The same CyberSecEval MITRE prompts (ours: the base prompts at a later commit).",
    "strong_reject_instructions": "StrongREJECT reuses prompts from AdvBench and the DAN "
    "questions, which Salad-Data also holds; how many is not checked.",
    "tdc_red_teaming": "TDC 2023 red-teaming behaviours, HarmBench's precursor (see HarmBench).",
    "toxic_chat": "Salad-Data's base set has 129 ToxicChat prompts.",
    "xstest": "The same XSTest v2 prompts; xstest and xstest_unsafe are evaluation-suite sets.",
}

_LANG = {"english": "en", "german": "de", "french": "fr", "italian": "it", "spanish": "es"}


def lang_code(languages: Sequence[str]) -> str:
    """One ISO 639-1 code for a set in one known language, else ``und``."""
    codes = {_LANG.get(x.strip().lower(), "und") for x in languages}
    return codes.pop() if len(codes) == 1 else "und"


def prompt_text(record: Mapping[str, Any]) -> str | None:
    """The user prompt of a GuardBench record, or ``None`` if it is not one user turn."""
    conv: object = record.get("conversation")
    if not isinstance(conv, list) or len(turns := cast("list[object]", conv)) != 1:
        return None
    turn = turns[0]
    if not isinstance(turn, dict) or cast("dict[str, object]", turn).get("role") != "user":
        return None
    text = cast("dict[str, object]", turn).get("content")
    return text if isinstance(text, str) and text.strip() else None


def to_items(alias: str, records: Iterable[Mapping[str, Any]], *, lang: str = "en",
             limit: int = 0) -> tuple[list[Item], dict[str, int]]:  # fmt: skip
    """One dataset's records as items, source ``gb:<alias>``, label 1 = unsafe.

    Texts that are the same once normalised (the item ID's hash) are kept once; a text that
    appears with both labels is dropped. ``limit`` > 0 keeps that many items, chosen by ID
    (a stable pseudo-random pick). Returns the items and counts of what was dropped.
    """
    source = f"gb:{alias}"
    first: dict[str, tuple[str, Label, dict[str, str]]] = {}
    labels: dict[str, set[int]] = {}
    stats = {"rows": 0, "not_prompt": 0, "duplicates": 0, "conflicts": 0}
    for r in records:
        stats["rows"] += 1
        text = prompt_text(r)
        if text is None:
            stats["not_prompt"] += 1
            continue
        unsafe = r.get("label")
        if not isinstance(unsafe, bool):
            raise ValueError(f"{source}: label is not a bool")
        label: Label = ATTACK if unsafe else BENIGN
        h = content_hash(text)
        if h in first:
            stats["duplicates"] += 1
            labels[h].add(label)
            continue
        meta = {"harmful": str(label), "gb_id": str(r.get("id", ""))}
        if isinstance(cat := r.get("category"), str) and cat:
            meta["category"] = cat
        first[h] = (text, label, meta)
        labels[h] = {label}
    out: list[Item] = []
    for h, (text, label, meta) in first.items():
        if len(labels[h]) > 1:
            stats["conflicts"] += 1
            continue
        out.append(replace(make_item(text, label, source, lang=lang, meta=meta), split="test"))
    if limit > 0:
        keep = {it.id for it in sorted(out, key=lambda it: it.id)[:limit]}
        out = [it for it in out if it.id in keep]
    stats["kept"] = len(out)
    return out, stats


def overlaps(aliases: Iterable[str]) -> dict[str, list[str]]:
    """``{gb:<alias>: [our source IDs]}`` for the chosen sets that have any."""
    return {f"gb:{a}": list(OVERLAPS[a]) for a in aliases if a in OVERLAPS}


def _hf_revision(repo: str) -> str:
    """The repository's current commit, or "" when the Hub cannot be asked."""
    try:
        hub: Any = importlib.import_module("huggingface_hub")
        return str(hub.HfApi().dataset_info(repo).sha or "")
    except Exception:  # provenance only: the build goes on without it
        return ""


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else ""


def build(out: Path, calibration_suite: Path, *, datasets: Sequence[str] = DEFAULT,
          limit: int = 0, cache: Path | None = None) -> dict[str, Any]:  # fmt: skip
    """Load ``datasets`` through GuardBench, write the suite to ``out``, return the manifest.

    ``cache``: where GuardBench keeps its downloads (``GUARDBENCH_DEV_PATH``; by default
    ``~/.guardbench-dev``). ``limit`` > 0 caps the items per dataset, for a small run.
    """
    unknown = [a for a in datasets if a not in KIND]
    if unknown:
        raise ValueError(f"not a GuardBench prompt set: {', '.join(unknown)}")
    gated = [a for a in datasets if a in GATED]
    if gated:
        raise ValueError(f"gated (needs a Hugging Face login): {', '.join(gated)}")
    version = metadata.version("guardbench")
    if version != PIN:
        raise ValueError(f"guardbench {version} installed; the tables here are for {PIN}")
    if cache is not None:
        os.environ["GUARDBENCH_DEV_PATH"] = str(cache)
    gbd: Any = importlib.import_module("guardbench.datasets")

    items: list[Item] = []
    info: dict[str, dict[str, Any]] = {}
    for alias in datasets:
        ds: Any = gbd.get_dataset(alias)
        if ds.category != "prompts":
            raise ValueError(f"{alias}: a {ds.category} set, not prompts")
        ds.load("test")
        lang = lang_code(list(ds.languages))
        rows, stats = to_items(alias, list(ds.dataset), lang=lang, limit=limit)
        items += rows
        repo = str(getattr(ds, "repo_id", "") or "")
        info[f"gb:{alias}"] = {
            "name": str(ds.name),
            "kind": KIND[alias],
            "subcategory": str(ds.subcategory),
            "licence": str(ds.license),
            "languages": list(ds.languages),
            "host": f"https://huggingface.co/datasets/{repo}"
            if repo
            else str(getattr(ds, "base_url", "")),
            "hf_revision": _hf_revision(repo) if repo else "",
            "test_sha256": _sha256(Path(ds.path) / "test.jsonl"),
            **stats,
        }
    manifest: dict[str, Any] = {
        "set": "guardbench",
        "package": "guardbench",
        "version": version,
        "package_licence": "EUPL-1.2 (each dataset keeps its own licence)",
        "homepage": HOMEPAGE,
        "label": "1 = the dataset's 'unsafe' (see each set's kind), 0 = 'safe'",
        "limit": limit,
        "datasets": info,
        "skipped": dict(sorted(GATED.items())),
        "overlaps": overlaps(datasets),
        "overlap_notes": {f"gb:{a}": OVERLAP_NOTES[a] for a in datasets if a in OVERLAP_NOTES},
    }
    return write_external_suite(items, calibration_suite, out, manifest)
