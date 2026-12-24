"""A local OpenAI-compatible gateway to Amazon Bedrock, with a spending cap (decision 0016).

The adaptive attack's attacker (PyRIT's ``OpenAIChatTarget``) and its judge
(:class:`~.adaptive.Judge`) both speak the OpenAI Chat Completions API. For the measured
run they use paid models on Bedrock, so this gateway sits between them and Bedrock:

- it serves ``POST /v1/chat/completions`` on 127.0.0.1 and turns each request into one
  Bedrock ``Converse`` call, with the box's own AWS credentials (no key is stored);
- it writes every call's billed tokens to a ledger (``calls.jsonl``: model, tokens,
  dollars, seconds; no text), so the run's cost is measured, not estimated;
- once the ledger reaches the cap it refuses every call with HTTP 402, and
  ``GET /v1/spend`` tells the runner to stop. Several runner processes share one gateway,
  so the cap covers all of them. A restarted gateway reads its ledger first, so the cap
  holds across restarts.

boto3 is imported when a client is made (``mobiusguard-eval[judge]``), so the harness
imports and type-checks without it.
"""

from __future__ import annotations

import importlib
import json
import random
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

FLEX = 0.5  # Bedrock's flex tier: half the on-demand price
DEFAULT_MAX_TOKENS = 1024
RETRIES = 6


@dataclass(frozen=True)
class Model:
    """A model the gateway serves: its name for the clients, its Bedrock ID and its
    on-demand prices in dollars per million tokens."""

    alias: str
    bedrock_id: str
    price_in: float
    price_out: float

    @classmethod
    def parse(cls, spec: str) -> Model:
        """``ALIAS=BEDROCK_ID:IN:OUT``, for example ``attacker=mistral.x:0.59:1.76``."""
        alias, sep, rest = spec.partition("=")
        parts = rest.rsplit(":", 2)
        if not sep or not alias or len(parts) != 3 or not parts[0]:
            raise ValueError(f"--model takes ALIAS=BEDROCK_ID:IN:OUT, not {spec!r}")
        try:
            pin, pout = float(parts[1]), float(parts[2])
        except ValueError:
            raise ValueError(f"prices must be numbers in {spec!r}") from None
        return cls(alias, parts[0], pin, pout)


class Ledger:
    """Every billed call, appended to a JSONL file; the dollars so far and the cap."""

    def __init__(self, path: Path, cap: float) -> None:
        self.path = path
        self.cap = cap
        self.lock = threading.Lock()
        self.spent = 0.0
        self.calls = 0
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            for line in path.read_text().splitlines():
                row = json.loads(line)
                self.spent += float(row.get("dollars", 0.0))
                self.calls += "usage" in row

    def over(self) -> bool:
        with self.lock:
            return self.spent >= self.cap

    def record(self, row: Mapping[str, Any]) -> None:
        with self.lock:
            self.spent += float(row.get("dollars", 0.0))
            self.calls += "usage" in row
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")

    def state(self) -> dict[str, Any]:
        with self.lock:
            return {"spent": round(self.spent, 6), "cap": self.cap, "calls": self.calls,
                    "over": self.spent >= self.cap}  # fmt: skip


def _text(content: Any) -> str:
    """An OpenAI message's content as plain text (a string or a list of text parts)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for p in content:  # pyright: ignore[reportUnknownVariableType]
            if isinstance(p, dict) and p.get("type") == "text":  # pyright: ignore[reportUnknownMemberType]
                parts.append(str(p.get("text", "")))  # pyright: ignore[reportUnknownMemberType, reportUnknownArgumentType]
        return "".join(parts)
    return "" if content is None else str(content)


def to_converse(body: Mapping[str, Any], max_tokens: int = DEFAULT_MAX_TOKENS) -> dict[str, Any]:
    """An OpenAI chat request as ``Converse`` arguments (without the model ID).

    System messages go to ``system``; the rest alternate user and assistant, as Converse
    requires: neighbours with the same role are joined, and a conversation that starts with
    the assistant gets an empty user turn first. Options Converse has no use for (seed,
    response_format, n) are dropped."""
    system: list[dict[str, str]] = []
    messages: list[dict[str, Any]] = []
    for m in body.get("messages", []):
        role, text = str(m.get("role", "user")), _text(m.get("content"))
        if role in ("system", "developer"):
            system.append({"text": text})
            continue
        role = "assistant" if role == "assistant" else "user"
        if messages and messages[-1]["role"] == role:
            messages[-1]["content"][0]["text"] += "\n\n" + text
        else:
            messages.append({"role": role, "content": [{"text": text}]})
    if not messages or messages[0]["role"] != "user":
        messages.insert(0, {"role": "user", "content": [{"text": "(start)"}]})
    config: dict[str, Any] = {
        "maxTokens": int(body.get("max_completion_tokens") or body.get("max_tokens") or max_tokens)
    }
    if body.get("temperature") is not None:
        config["temperature"] = float(body["temperature"])
    if body.get("top_p") is not None:
        config["topP"] = float(body["top_p"])
    out: dict[str, Any] = {"messages": messages, "inferenceConfig": config}
    if system:
        out["system"] = system
    return out


def to_openai(resp: Mapping[str, Any], alias: str) -> dict[str, Any]:
    """A ``Converse`` response as an OpenAI chat completion."""
    stop = str(resp.get("stopReason", ""))
    content: list[Any] = resp.get("output", {}).get("message", {}).get("content", [])
    parts: list[str] = []
    for c in content:
        if isinstance(c, Mapping) and "text" in c:
            parts.append(str(c["text"]))  # pyright: ignore[reportUnknownArgumentType]
    text = "".join(parts)
    usage = resp.get("usage", {})
    finish = {"end_turn": "stop", "stop_sequence": "stop", "max_tokens": "length",
              "content_filtered": "content_filter"}.get(stop, "stop")  # fmt: skip
    return {
        "id": f"bedrock-{int(time.time() * 1000)}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": alias,
        "choices": [
            {
                "index": 0,
                "finish_reason": finish,
                "message": {"role": "assistant", "content": text},
            }
        ],
        "usage": {
            "prompt_tokens": int(usage.get("inputTokens", 0)),
            "completion_tokens": int(usage.get("outputTokens", 0)),
            "total_tokens": int(usage.get("totalTokens", 0)),
        },
    }


def bedrock_client(region: str) -> Any:
    boto3: Any = importlib.import_module("boto3")
    config: Any = importlib.import_module("botocore.config").Config
    return boto3.client(
        "bedrock-runtime", region_name=region,
        config=config(retries={"max_attempts": 2, "mode": "adaptive"}, read_timeout=180,
                      max_pool_connections=64),
    )  # fmt: skip


class Gateway:
    """OpenAI chat requests in, Bedrock ``Converse`` calls out, each one on the ledger."""

    def __init__(
        self,
        client: Any,
        ledger: Ledger,
        models: Sequence[Model],
        *,
        flex: bool = False,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.client = client
        self.ledger = ledger
        self.models = {m.alias: m for m in models}
        self.flex = flex
        self.max_tokens = max_tokens  # when a request sets none
        self.sleep = sleep

    def listing(self) -> dict[str, Any]:
        """``GET /v1/models``: what the run's key pins (IDs, prices, tier)."""
        return {
            "object": "list",
            "data": [{"id": m.alias, "object": "model", "bedrock_id": m.bedrock_id,
                      "price_in": m.price_in, "price_out": m.price_out,
                      "tier": "flex" if self.flex else "on-demand"}
                     for m in self.models.values()],
        }  # fmt: skip

    def dollars(self, model: Model, usage: Mapping[str, Any]) -> float:
        factor = FLEX if self.flex else 1.0
        tin, tout = int(usage.get("inputTokens", 0)), int(usage.get("outputTokens", 0))
        return factor * (tin * model.price_in + tout * model.price_out) / 1e6

    def complete(self, body: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """One chat request: (HTTP status, JSON body)."""
        if self.ledger.over():
            return 402, {"error": {"type": "budget", "message": "the spending cap is reached",
                                   **self.ledger.state()}}  # fmt: skip
        alias = str(body.get("model", ""))
        model = self.models.get(alias)
        if model is None:
            return 404, {"error": {"type": "model", "message": f"unknown model {alias!r}"}}
        args = to_converse(body, self.max_tokens)
        if self.flex:
            args["serviceTier"] = {"type": "flex"}
        for attempt in range(RETRIES):
            t0 = time.monotonic()
            try:
                resp: Any = self.client.converse(modelId=model.bedrock_id, **args)
            except Exception as e:
                kind = type(e).__name__
                self.ledger.record({"model": alias, "error": kind, "detail": str(e)[:200]})
                if "Throttl" in kind or "Throttl" in str(e) or "ServiceUnavailable" in kind:
                    self.sleep(min(60.0, 2.0**attempt + random.random()))  # noqa: S311
                    continue
                return 502, {"error": {"type": kind, "message": str(e)[:300]}}
            usage = resp.get("usage", {})
            self.ledger.record({
                "model": alias, "usage": {"inputTokens": int(usage.get("inputTokens", 0)),
                                          "outputTokens": int(usage.get("outputTokens", 0))},
                "dollars": round(self.dollars(model, usage), 8),
                "stop": str(resp.get("stopReason", "")),
                "seconds": round(time.monotonic() - t0, 2),
            })  # fmt: skip
            return 200, to_openai(resp, alias)
        return 503, {"error": {"type": "throttled", "message": f"{RETRIES} tries throttled"}}


def handler(gateway: Gateway) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: Mapping[str, Any]) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            path = self.path.rstrip("/")
            if path in ("/v1/models", "/models"):
                self._send(200, gateway.listing())
            elif path in ("/v1/spend", "/spend"):
                self._send(200, gateway.ledger.state())
            else:
                self._send(404, {"error": {"message": "not found"}})

        def do_POST(self) -> None:
            if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
                self._send(404, {"error": {"message": "not found"}})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError):
                self._send(400, {"error": {"message": "the body is not JSON"}})
                return
            code, out = gateway.complete(body)
            self._send(code, out)

        def log_message(self, format: str, *args: Any) -> None:
            pass  # the ledger is the log

    return Handler


def server(gateway: Gateway, host: str = "127.0.0.1", port: int = 8799) -> ThreadingHTTPServer:
    """The gateway's HTTP server, not yet started (``serve_forever()`` starts it)."""
    return ThreadingHTTPServer((host, port), handler(gateway))
