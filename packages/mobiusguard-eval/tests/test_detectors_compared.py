"""Detectors scored for comparison only (2026-11-28): pinned, windowed, not in the proxy."""

from __future__ import annotations

import re

from mobiusguard.classifier import HF_MODELS
from mobiusguard_eval import detectors
from mobiusguard_eval.detectors.hf import COMPARED_MODELS


def test_compared_models_are_pinned_and_permissive() -> None:
    assert set(COMPARED_MODELS) == set(detectors.COMPARED)
    for spec in COMPARED_MODELS.values():
        assert re.fullmatch(r"[0-9a-f]{40}", spec.revision)
        assert spec.licence == "Apache-2.0"
        assert spec.max_length == 2048  # as their model cards run them


def test_they_are_not_proxy_classifiers_or_pipeline_defaults() -> None:
    assert not set(COMPARED_MODELS) & set(HF_MODELS)
    assert not set(detectors.COMPARED) & set(detectors.NAMES)
    assert set(detectors.COMPARED) <= set(detectors.GPU)
