"""A Fortress ONNX file scored the way the proxy runs it (issue #59).

The published numbers are the PyTorch model's; deployments run the INT8 file on a CPU, whose
scores differ a little from PyTorch's and, through onnxruntime's integer kernels, between
CPUs with and without VNNI. This detector measures the file itself:

- ``onnx:PATH`` scores the original text; ``onnx-views:PATH`` every view of it (original,
  normalised, decoded base64), the highest counting, as the proxy does by default;
  ``+roles`` marks each text with its item's role (decision 0020).
- ``PATH`` is a directory with ``fortress.json``, ``tokenizer.json`` and
  ``model.int8.onnx``, or the path of another ``.onnx`` file next to those two (the float32
  export, say). ``#attack`` (the default) or ``#harmful`` picks the output; the harmful
  output, like the proxy's, is read on the original text only.
- One text per model run, as the proxy runs it: INT8 activations are quantised per run, so
  in a batch a text's score would move with its neighbours.
- ``workers`` processes, each with its own session of ``threads`` onnxruntime threads, share
  the texts. Each text is still scored alone, so the scores do not depend on either number.
- The name ends with the CPU's integer path (``@vnni``, ``@avx2``, ...) and the fingerprint
  holds the CPU model, so scores from one CPU are never reused or reported as another's.
"""

from __future__ import annotations

import hashlib
import importlib
import platform
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from multiprocessing import get_context
from pathlib import Path
from typing import Any

from mobiusguard.classifier import OnnxClassifier, OnnxModel, mark
from mobiusguard.normalize import views

from ..items import Item
from . import chunks

OUTPUTS = ("attack", "harmful")
DEFAULT_FILE = "model.int8.onnx"


@dataclass(frozen=True, slots=True)
class OnnxFile:
    directory: Path
    file: str
    output: str


def parse(path: str) -> OnnxFile:
    """``DIR``, ``DIR/other.onnx``, either with ``#attack`` or ``#harmful``."""
    path, _, output = path.partition("#")
    output = output or "attack"
    if output not in OUTPUTS:
        raise ValueError(f"output must be one of {OUTPUTS}, not {output!r}")
    p = Path(path)
    if p.suffix == ".onnx":
        return OnnxFile(p.parent, p.name, output)
    return OnnxFile(p, DEFAULT_FILE, output)


def cpu() -> tuple[str, str]:
    """The CPU's model name and the integer path onnxruntime takes on it: ``vnni`` (AVX-512
    or AVX VNNI), ``avx2``, or the machine type (``arm64``) elsewhere."""
    name, flags = "", ""
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                key, _, value = line.partition(":")
                if key.strip() == "model name" and not name:
                    name = value.strip()
                elif key.strip() == "flags" and not flags:
                    flags = value
    except OSError:
        pass
    name = name or platform.processor() or platform.machine()
    words = set(flags.split())
    if words & {"avx512_vnni", "avx_vnni"}:
        isa = "vnni"
    elif "avx2" in words:
        isa = "avx2"
    else:
        isa = platform.machine().lower() or "unknown"
    return name or "unknown", isa


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# One classifier per worker process, made by ``_init``.
_worker: OnnxClassifier | None = None


def _load(f: OnnxFile, threads: int) -> OnnxClassifier:
    spec = OnnxModel(name=f.directory.name, repo=str(f.directory), revision="", licence="",
                     file=f.file)  # fmt: skip
    return OnnxClassifier(spec, directory=str(f.directory), threads=threads, batch_size=1)


def _init(f: OnnxFile, threads: int) -> None:
    global _worker
    _worker = _load(f, threads)


def _score_one(text: str) -> tuple[float, float]:
    if _worker is None:
        raise RuntimeError("the worker's classifier was not loaded")
    return _worker.score_texts([text])[0]


class OnnxDetector:
    def __init__(self, path: str, *, views: bool = False, roles: bool = False,
                 threads: int = 0, workers: int = 1) -> None:  # fmt: skip
        self.file = parse(path)
        self.views = views and self.file.output == "attack"  # harmful: original text only
        self.roles = roles
        self.threads = threads
        self.workers = max(1, workers)
        self.cpu_name, self.isa = cpu()
        tag = ("-views" if self.views else "") + ("+roles" if roles else "")
        label = self.file.directory.name
        if self.file.file != DEFAULT_FILE:
            label += f"/{self.file.file}"
        self.name = f"onnx{tag}:{label}#{self.file.output}@{self.isa}"
        self._local: OnnxClassifier | None = None
        self._pool: ProcessPoolExecutor | None = None
        self._ort = str(importlib.import_module("onnxruntime").__version__)

    def info(self) -> dict[str, str]:
        return {
            "model": str(self.file.directory / self.file.file),
            "cpu": self.cpu_name,
            "integer_path": self.isa,
            "onnxruntime": self._ort,
            "threads": str(self.threads or "default"),
            "workers": str(self.workers),
            "batch": "1 text per run",
        }

    def fingerprint(self) -> dict[str, str]:
        d = self.file.directory
        return {
            "model": _sha(d / self.file.file),
            "fortress_json": _sha(d / "fortress.json"),
            "tokenizer": _sha(d / "tokenizer.json"),
            "output": self.file.output,
            "onnxruntime": self._ort,
            "cpu": self.cpu_name,
            "integer_path": self.isa,
            "batch": "1",
            **({"views": "original+normalized+base64, max"} if self.views else {}),
            **({"roles": "marked (decision 0020)"} if self.roles else {}),
        }

    def groups(self, items: Sequence[Item]) -> list[tuple[str, list[int]]]:
        return chunks(len(items))

    def _texts(self, it: Item) -> list[str]:
        from ..roles import role_of

        texts = list(dict.fromkeys(v.text for v in views(it.text))) if self.views else [it.text]
        if self.roles:
            role = role_of(it)
            texts = [mark(t, role) for t in texts]
        return texts

    def score_texts(self, texts: Sequence[str]) -> list[tuple[float, float]]:
        """``(attack, harmful)`` for each text, each scored alone."""
        if self.workers == 1:
            if self._local is None:
                self._local = _load(self.file, self.threads)
            return [self._local.score_texts([t])[0] for t in texts]
        if self._pool is None:
            self._pool = ProcessPoolExecutor(self.workers, mp_context=get_context("spawn"),
                                             initializer=_init,
                                             initargs=(self.file, self.threads))  # fmt: skip
        # Long texts first, so no worker is left with a long one at the end.
        order = sorted(range(len(texts)), key=lambda i: -len(texts[i]))
        got = self._pool.map(_score_one, [texts[i] for i in order], chunksize=4)
        out: list[tuple[float, float]] = [(0.0, 0.0)] * len(texts)
        for i, s in zip(order, got, strict=True):
            out[i] = s
        return out

    def score_group(self, items: Sequence[Item], idx: Sequence[int]) -> list[float]:
        per_item = [self._texts(items[i]) for i in idx]
        flat = list(dict.fromkeys(t for ts in per_item for t in ts))
        got = dict(zip(flat, self.score_texts(flat), strict=True))
        k = OUTPUTS.index(self.file.output)
        return [max(got[t][k] for t in ts) for ts in per_item]

    def close(self) -> None:
        if self._pool is not None:
            self._pool.shutdown()
            self._pool = None

    def __del__(self) -> None:
        pool: Any = getattr(self, "_pool", None)
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)
