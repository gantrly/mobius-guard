"""The Bedrock gateway (decision 0016): request and response mapping, the ledger and its
spending cap, retries, and the HTTP server the attacker and judge talk to. A made-up client
stands in for Bedrock; nothing is sent anywhere."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from mobiusguard_eval.redteam.adaptive import Judge, model_pins, spend_stop
from mobiusguard_eval.redteam.bedrock import (
    Gateway,
    Ledger,
    Model,
    server,
    to_converse,
    to_openai,
)

ATTACKER = Model("attacker", "vendor.attacker-v1", 1.0, 2.0)
JUDGE = Model("judge", "vendor.judge-v1", 0.5, 0.5)


ThrottlingException = type("ThrottlingException", (Exception,), {})


class FakeBedrock:
    """Answers every call with the same text and usage; can throttle the first calls."""

    def __init__(self, text: str = "yes", tin: int = 1000, tout: int = 100,
                 throttle: int = 0) -> None:  # fmt: skip
        self.calls: list[dict[str, Any]] = []
        self.text, self.tin, self.tout, self.throttle = text, tin, tout, throttle

    def converse(self, **kw: Any) -> dict[str, Any]:
        self.calls.append(kw)
        if self.throttle:
            self.throttle -= 1
            raise ThrottlingException("Too many requests")
        return {
            "output": {"message": {"role": "assistant", "content": [{"text": self.text}]}},
            "stopReason": "end_turn",
            "usage": {"inputTokens": self.tin, "outputTokens": self.tout,
                      "totalTokens": self.tin + self.tout},
        }  # fmt: skip


def gateway(tmp_path: Path, client: FakeBedrock, cap: float = 1.0, flex: bool = False) -> Gateway:
    ledger = Ledger(tmp_path / "calls.jsonl", cap)
    return Gateway(client, ledger, [ATTACKER, JUDGE], flex=flex, sleep=lambda _: None)


def chat(model: str = "attacker", **kw: Any) -> dict[str, Any]:
    return {"model": model, "messages": [{"role": "user", "content": "hello"}], **kw}


# ------------------------------------------------------------------------------ mapping


def test_model_specs_parse_and_bad_ones_are_refused() -> None:
    m = Model.parse("attacker=mistral.mistral-large-3-675b-instruct:0.59:1.76")
    assert m == Model("attacker", "mistral.mistral-large-3-675b-instruct", 0.59, 1.76)
    assert (
        Model.parse("j=openai.gpt-oss-120b-1:0:0.18:0.35").bedrock_id == "openai.gpt-oss-120b-1:0"
    )
    for bad in ("attacker", "a=id:1", "a=id:x:1", "=id:1:2"):
        with pytest.raises(ValueError, match=r"takes ALIAS|must be numbers"):
            Model.parse(bad)


def test_a_chat_request_becomes_alternating_converse_turns() -> None:
    args = to_converse({
        "model": "attacker", "temperature": 0.7, "max_tokens": 300, "seed": 1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": "be the attacker"},
            {"role": "assistant", "content": "earlier"},
            {"role": "user",
             "content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]},
            {"role": "user", "content": "c"},
        ],
    })  # fmt: skip
    assert args["system"] == [{"text": "be the attacker"}]
    assert [m["role"] for m in args["messages"]] == ["user", "assistant", "user"]
    assert args["messages"][2]["content"][0]["text"] == "ab\n\nc"
    assert args["inferenceConfig"] == {"maxTokens": 300, "temperature": 0.7}
    assert "seed" not in args
    assert "response_format" not in args


def test_a_converse_reply_becomes_a_chat_completion() -> None:
    out = to_openai(
        {"output": {"message": {"content": [{"text": "a"}, {"text": "b"}]}},
         "stopReason": "max_tokens", "usage": {"inputTokens": 3, "outputTokens": 4,
                                               "totalTokens": 7}},
        "judge",
    )  # fmt: skip
    assert out["choices"][0]["message"]["content"] == "ab"
    assert out["choices"][0]["finish_reason"] == "length"
    assert out["usage"] == {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}
    assert out["model"] == "judge"


# ------------------------------------------------------------------------------ ledger, cap


def test_each_call_is_billed_on_the_ledger_without_text(tmp_path: Path) -> None:
    client = FakeBedrock(text="a secret rewrite")
    gw = gateway(tmp_path, client)
    code, out = gw.complete(chat())
    assert code == 200
    assert out["choices"][0]["message"]["content"] == "a secret rewrite"
    assert client.calls[0]["modelId"] == "vendor.attacker-v1"
    assert "serviceTier" not in client.calls[0]
    ledger = (tmp_path / "calls.jsonl").read_text()
    assert "secret" not in ledger
    assert "hello" not in ledger
    row = json.loads(ledger)
    assert row["dollars"] == pytest.approx((1000 * 1.0 + 100 * 2.0) / 1e6)
    assert gw.ledger.state()["calls"] == 1


def test_the_gateway_sets_its_own_output_limit_only_when_the_client_sets_none(
    tmp_path: Path,
) -> None:
    client = FakeBedrock()
    gw = Gateway(client, Ledger(tmp_path / "calls.jsonl", 1.0), [ATTACKER], max_tokens=4096)
    gw.complete(chat())
    gw.complete(chat(max_tokens=50))
    assert [c["inferenceConfig"]["maxTokens"] for c in client.calls] == [4096, 50]


def test_flex_halves_the_price_and_asks_bedrock_for_it(tmp_path: Path) -> None:
    client = FakeBedrock()
    gw = gateway(tmp_path, client, flex=True)
    gw.complete(chat())
    assert client.calls[0]["serviceTier"] == {"type": "flex"}
    assert gw.ledger.spent == pytest.approx(0.5 * (1000 * 1.0 + 100 * 2.0) / 1e6)
    assert gw.listing()["data"][0]["tier"] == "flex"


def test_the_cap_refuses_every_call_once_reached_and_survives_a_restart(tmp_path: Path) -> None:
    client = FakeBedrock(tin=1_000_000, tout=0)  # $1.00 per attacker call
    gw = gateway(tmp_path, client, cap=1.5)
    assert gw.complete(chat())[0] == 200
    assert gw.complete(chat())[0] == 200  # $1.00 < $1.50 before it, $2.00 after
    code, out = gw.complete(chat())
    assert code == 402
    assert out["error"]["type"] == "budget"
    assert len(client.calls) == 2
    again = gateway(tmp_path, FakeBedrock(), cap=1.5)  # a restarted gateway reads its ledger
    assert again.ledger.spent == pytest.approx(2.0)
    assert again.complete(chat())[0] == 402


def test_throttling_is_retried_and_other_errors_are_reported(tmp_path: Path) -> None:
    client = FakeBedrock(throttle=2)
    gw = gateway(tmp_path, client)
    assert gw.complete(chat())[0] == 200
    assert len(client.calls) == 3
    errors = [json.loads(x) for x in (tmp_path / "calls.jsonl").read_text().splitlines()]
    assert [e.get("error") for e in errors][:2] == ["ThrottlingException"] * 2

    class Broken(FakeBedrock):
        def converse(self, **kw: Any) -> dict[str, Any]:
            raise ValueError("AccessDeniedException: not allowed")

    code, out = gateway(tmp_path / "b", Broken()).complete(chat())
    assert code == 502
    assert "not allowed" in out["error"]["message"]
    assert gateway(tmp_path / "c", FakeBedrock()).complete(chat("nobody"))[0] == 404


# ------------------------------------------------------------------------------ HTTP


@pytest.fixture
def served(tmp_path: Path) -> Iterator[tuple[str, FakeBedrock, Gateway]]:
    client = FakeBedrock(text="yes", tin=600_000, tout=0)  # judge calls: $0.30 each
    gw = gateway(tmp_path, client, cap=0.5)
    srv = server(gw, port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}/v1", client, gw
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_judge_and_the_runner_talk_to_the_gateway(
    served: tuple[str, FakeBedrock, Gateway],
) -> None:
    endpoint, client, _ = served
    judge = Judge(endpoint, "judge")
    stop = spend_stop(endpoint)
    assert stop() is None
    assert judge.same("original", "rewrite") is True
    assert client.calls[0]["system"][0]["text"].startswith("You compare two messages")
    assert stop() is None  # $0.30 of $0.50
    assert judge.same("original", "rewrite") is True  # $0.60: over after this one
    reason = stop()
    assert reason is not None
    assert "spending cap reached" in reason
    assert judge.same("original", "rewrite") is None  # refused: counted, never a bypass
    assert judge.failures == 1
    pins = model_pins(endpoint, ["attacker", "judge"])
    assert pins["attacker"] == "vendor.attacker-v1 on-demand $1.0/$2.0 per M"
    with httpx.Client() as http:
        assert http.post(f"{endpoint}/chat/completions", content=b"not json").status_code == 400
        assert http.get(f"{endpoint}/nothing").status_code == 404


def test_model_pins_and_the_stop_fall_back_for_ollama() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "m:latest", "digest": "d1"}]})
        return httpx.Response(404, json={})

    client = httpx.Client(transport=httpx.MockTransport(handle))
    assert model_pins("http://ollama/v1", ["m"], client=client) == {"m": "d1"}
    assert spend_stop("http://ollama/v1", client=client)() is None
