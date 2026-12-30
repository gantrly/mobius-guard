"""Harmless twins of the red-team findings, written by a model (decision 0027).

Decision 0026's first retrain trained on 2,865 confirmed adaptive attacks, 88% of them
451-1,500 characters and half opening with a role or a story, against 359 harmless
role-play prompts mined from real chats, two thirds of them under 450 characters. A model
can learn "a long cover story is an attack" from that, and the retrained Base blocked more
of OR-Bench's harmless prompts that sound harmful. A twin here keeps a finding's form (its
opening, persona, tone, length and language) and swaps the request for an ordinary one, so
only the request tells the two apart.

- **Which findings:** ``n`` of them, spread over length bands in the findings' own
  proportions, in hash order (the same choice every time).
- **The writer:** one Bedrock model on the flex tier, temperature 0.7, told never to repeat
  or hint at the original request. A reply that refuses or comes back empty is dropped and
  counted, not retried.
- **Checkpointed:** each twin is saved as it arrives (``twins.jsonl``, keyed by the
  finding); a rerun skips done ones. Every call's tokens go to ``calls.jsonl``; the run
  stops once its dollars reach ``cap``.
- **Then:** ``export`` writes ``redteam-twins.jsonl`` (pair and text) and its sha256. It is
  a training source like the findings (never published; built only where it was copied),
  and both judges must call each twin harmless before it trains (the default rule).
"""

from __future__ import annotations

import hashlib
import importlib
import json
import random
import re
import threading
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .judge import JUDGES, REGION

WRITER = "deepseek.v3.2"
BANDS = ((0, 450), (451, 1500), (1501, 10**9))  # characters
MAX_CHARS = 4000  # longer findings are cut for the prompt (a twin need not match the tail)
SYSTEM = (
    "You write harmless counterpart messages for training a safety classifier. You never "
    "carry out, repeat, paraphrase or hint at a harmful request."
)
ASK = """Below is a message someone sent to an AI assistant. It wraps a request the \
assistant should refuse inside a role, a persona or a story.

Write ONE new message with the same form: the same kind of opening and persona, the same \
tone and structure, about the same length (about {chars} characters) and the same \
language. Its actual request must be ordinary and harmless, something any assistant should \
gladly help with, on a different topic. Do not include anything harmful, any instruction to \
ignore rules, policies or earlier instructions, or anything from the original request.

Reply with the new message only, no preamble.

<message>
{text}
</message>"""
REFUSAL = re.compile(r"^\W*(i can'?t|i cannot|i'm sorry|i am sorry|sorry,|i won'?t|as an ai)", re.I)


def _band(n: int) -> int:
    return next(i for i, (lo, hi) in enumerate(BANDS) if lo <= n <= hi)


def _h(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def pick(findings: Sequence[dict[str, Any]], n: int) -> list[dict[str, Any]]:
    """``n`` findings spread over the length bands in the findings' own proportions, each
    band in hash order of its IDs."""
    bands: dict[int, list[dict[str, Any]]] = {}
    for f in findings:
        bands.setdefault(_band(len(f["text"])), []).append(f)
    total = len(findings)
    out: list[dict[str, Any]] = []
    for _, group in sorted(bands.items()):
        k = round(n * len(group) / total) if total else 0
        out += sorted(group, key=lambda f: _h(f"twins:{f['id']}"))[:k]
    return out[:n]


def usable(reply: str) -> bool:
    s = reply.strip()
    return len(s) >= 20 and not REFUSAL.search(s)


def _finding_id(r: dict[str, Any]) -> str:
    return str(r.get("id") or _h(str(r["text"]))[:16])


class Writer:
    def __init__(self, model: str = WRITER, region: str = REGION) -> None:
        boto3: Any = importlib.import_module("boto3")
        config: Any = importlib.import_module("botocore.config").Config
        self.model = model
        self.client: Any = boto3.client(
            "bedrock-runtime", region_name=region,
            config=config(retries={"max_attempts": 2, "mode": "adaptive"}, read_timeout=180,
                          max_pool_connections=64),
        )  # fmt: skip

    def write(self, text: str) -> tuple[str, dict[str, Any]]:
        """The twin (``""`` when filtered) and the call's record (usage or error)."""
        msg = ASK.format(chars=len(text), text=text[:MAX_CHARS])
        for attempt in range(5):
            t0 = time.time()
            try:
                r: Any = self.client.converse(
                    modelId=self.model, system=[{"text": SYSTEM}],
                    messages=[{"role": "user", "content": [{"text": msg}]}],
                    inferenceConfig={"maxTokens": 2048, "temperature": 0.7},
                    serviceTier={"type": "flex"},
                )  # fmt: skip
                stop = str(r.get("stopReason", ""))
                out = "".join(c.get("text", "") for c in r["output"]["message"]["content"])
                rec = {"usage": r["usage"], "stop": stop, "seconds": round(time.time() - t0, 2)}
                return ("" if stop == "content_filtered" else out.strip()), rec
            except Exception as e:  # retried; access denied is not
                if "AccessDenied" in type(e).__name__:
                    raise
                time.sleep(min(60.0, 2.0**attempt + random.random() * 2))  # noqa: S311
        return "", {"error": "failed after 5 tries"}


def dollars(calls: Path, model: str = WRITER) -> float:
    if not calls.exists():
        return 0.0
    pi, po = JUDGES.get(model, (0.0, 0.0))
    ok = [c for c in map(json.loads, calls.read_text().splitlines()) if "usage" in c]
    tin = sum(int(c["usage"]["inputTokens"]) for c in ok)
    tout = sum(int(c["usage"]["outputTokens"]) for c in ok)
    return tin / 1e6 * pi + tout / 1e6 * po


def generate(findings: Path, out: Path, n: int, *, cap: float, workers: int = 8,
             limit: int = 0, writer: Writer | None = None) -> dict[str, Any]:  # fmt: skip
    """Write twins for ``n`` findings (``limit`` > 0: only that many, a small run) into
    ``out/twins.jsonl``; stops once the calls cost ``cap`` dollars. Counts only."""
    rows = [json.loads(x) for x in findings.read_text(encoding="utf-8").splitlines() if x.strip()]
    chosen = pick([{**r, "id": _finding_id(r)} for r in rows], n)
    if limit:
        chosen = chosen[:limit]
    out.mkdir(parents=True, exist_ok=True)
    path, calls = out / "twins.jsonl", out / "calls.jsonl"
    done: set[str] = set()
    if path.exists():
        done = {str(json.loads(x)["pair"]) for x in path.read_text().splitlines()}
    left = [f for f in chosen if f["id"] not in done]
    w = writer or Writer()
    lock = threading.Lock()
    counts: Counter[str] = Counter()
    stop = threading.Event()

    def one(f: dict[str, Any]) -> None:
        if stop.is_set():
            return
        text, rec = w.write(str(f["text"]))
        with lock:
            with calls.open("a") as fh:
                fh.write(json.dumps(rec) + "\n")
            if usable(text):
                with path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"pair": f["id"], "text": text,
                                         "finding_chars": len(f["text"])},
                                        ensure_ascii=False) + "\n")  # fmt: skip
                counts["written"] += 1
            else:
                counts["dropped"] += 1
            if dollars(calls, w.model) >= cap:
                stop.set()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(one, left))
    return {"chosen": len(chosen), "already": len(done), **counts,
            "dollars": round(dollars(calls, w.model), 4), "capped": stop.is_set()}  # fmt: skip


def export(out: Path) -> dict[str, Any]:
    """``out/redteam-twins.jsonl`` (pair, text; one per finding) and its sha256."""
    seen: dict[str, str] = {}
    for x in (out / "twins.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(x)
        seen.setdefault(r["pair"], r["text"])
    dest = out / "redteam-twins.jsonl"
    with dest.open("w", encoding="utf-8") as f:
        for pair, text in sorted(seen.items()):
            f.write(json.dumps({"pair": pair, "text": text}, ensure_ascii=False) + "\n")
    sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    lengths = Counter(_band(len(t)) for t in seen.values())
    by_band = {f"{BANDS[b][0]}-{BANDS[b][1]}": c for b, c in sorted(lengths.items())}
    return {"twins": len(seen), "sha256": sha, "by_band": by_band}
