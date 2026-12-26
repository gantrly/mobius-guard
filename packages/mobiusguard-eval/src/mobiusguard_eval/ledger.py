"""The provenance ledger: every dataset, where it comes from, and who trained on it.

Decision 0006, rule 1. A source is registered with its licence, the exact revision we
read, and the known models trained on it, so a table can mark contaminated comparisons.
Data is never committed: each source knows how to fetch its pinned files into a local
cache and turn them into :class:`~mobiusguard_eval.items.Item` objects.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .items import Item

Role = Literal["attack", "benign", "mixed", "calibration"]


@dataclass(frozen=True, slots=True)
class Remote:
    """One file to fetch. ``sha256`` is required for plain URLs and local files; Hugging
    Face pins by ``revision`` (a commit hash), which already fixes the content.

    A ``local`` file is one we made and never publish (the red-team findings of decision
    0026): it is copied into the cache by ``mobiusguard-eval train-install`` on the machine
    that builds the training set, and found there by its sha256."""

    kind: Literal["hf_dataset", "url", "local"]
    location: str  # repo ID for hf_dataset, URL for url, file name for local
    path: str = ""  # file inside the repo (hf_dataset)
    revision: str = ""
    sha256: str = ""
    # hf_dataset Parquet only: fetch just these columns (a dataset whose images would
    # otherwise be most of the download)
    columns: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Source:
    id: str
    title: str
    homepage: str
    licence: str  # SPDX ID, or a short description when there is none
    role: Role
    files: tuple[Remote, ...]
    parse: Callable[[list[Path]], Iterable[Item]]
    languages: tuple[str, ...] = ("en",)
    trained_on_by: tuple[str, ...] = ()  # detector names known to have trained on it
    redistributable: bool = True
    notes: str = ""
    cap: int = 0  # training sources only: items kept at most, when below the build's cap


LEDGER: dict[str, Source] = {}
# Datasets that both a training and an evaluation source read, each from different files.
# Training builds also drop near duplicates of the suite, so the files must not overlap.
SHARED_REPOS = {
    "allenai/WildChat-4.8M": "wildchat_dev trains on 6 files; wildchat_dev_test reads 4 others",
}
# Training sources for the v0.2 classifier (decision 0012). Kept apart from LEDGER, so the
# evaluation suite never includes them; none of LEDGER's sources may appear here.
TRAINING: dict[str, Source] = {}


def register(source: Source, *, ledger: dict[str, Source] = LEDGER) -> Source:
    if source.id in LEDGER or source.id in TRAINING:
        raise ValueError(f"duplicate source {source.id}")
    for f in source.files:
        if f.kind in ("url", "local") and len(f.sha256) != 64:
            raise ValueError(f"{source.id}: {f.kind} files need a sha256")
        if f.kind == "hf_dataset" and len(f.revision) != 40:
            raise ValueError(f"{source.id}: pin Hugging Face files to a commit hash")
    ledger[source.id] = source
    return source
