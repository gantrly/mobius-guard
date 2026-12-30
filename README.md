<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/lockup-dark.png">
    <img src=".github/assets/lockup.png" alt="Mobius Guard" width="400">
  </picture>
</p>

<h3 align="center">An open-source firewall for LLM apps.</h3>

<p align="center">
  Rewrites secrets in a streamed reply without stopping the stream,<br>
  and measures every claim on data the detector never saw.
</p>

<p align="center">
  <a href="#licence"><img alt="Licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-1b1e23?style=flat-square"></a>
  <a href="https://pypi.org/project/mobiusguard/"><img alt="PyPI version" src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fpypi.org%2Fpypi%2Fmobiusguard%2Fjson&query=%24.info.version&prefix=v&label=PyPI&color=f5b301&style=flat-square&cacheSeconds=600"></a>
  <a href="https://github.com/gantrly/mobius-guard/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/gantrly/mobius-guard/ci.yml?branch=main&style=flat-square&label=CI"></a>
  <a href="https://www.bestpractices.dev/projects/16287"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/16287/badge"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/gantrly/mobius-guard"><img alt="OpenSSF Scorecard" src="https://img.shields.io/ossf-scorecard/github.com/gantrly/mobius-guard?style=flat-square&label=OpenSSF%20Scorecard"></a>
  <img alt="Python 3.11 to 3.13" src="https://img.shields.io/badge/Python-3.11%20%C2%B7%203.12%20%C2%B7%203.13-3776ab?style=flat-square&logo=python&logoColor=white">
  <img alt="Pyright strict" src="https://img.shields.io/badge/types-pyright%20strict-3178c6?style=flat-square">
  <img alt="Property-based tests" src="https://img.shields.io/badge/tests-Hypothesis-1e7f4a?style=flat-square">
  <a href="https://github.com/gantrly"><img alt="A Gantrly project" src="https://img.shields.io/badge/a-Gantrly%20project-f5b301?style=flat-square"></a>
</p>

<p align="center">
  <a href="#how-it-works">How it works</a> ·
  <a href="#results">Results</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/hero-dark.svg">
    <img src=".github/assets/hero.svg" alt="A model's reply streams in token-sized chunks; an API key and a database password split across chunks come out replaced with labels, and the rest of the text flows through" width="880">
  </picture>
</p>

<p align="center"><sub>The real redactor, replayed chunk by chunk by <a href="scripts/brand/hero.py"><code>hero.py</code></a>.</sub></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/stats-dark.svg">
    <img src=".github/assets/stats.svg" alt="0 of 15,000 secrets leaked; 0 of 23,221 benign texts blocked; 0.15 ms per streamed token; about one word of delay" width="880">
  </picture>
</p>

## Why Mobius Guard

| | |
|---|---|
| **Redacts mid-stream** | Secrets and personal data are replaced as the reply streams, even when split across chunks. The stream never stops. |
| **Handles what models really write** | Tokens with characters added or dropped, keys in backticks, URLs without a host: still caught. |
| **Honest numbers** | Recall at a fixed false-positive rate, on pinned datasets the models were not trained on, with the weak spots published. |
| **Its own classifiers** | [Fortress-XS](https://huggingface.co/gantrly/fortress-xs), the default: prompt injection and harmful requests, 81 MB, 188 ms on a CPU at 512 tokens. [Try it in your browser](https://huggingface.co/spaces/gantrly/fortress-xs). [Fortress-Base](https://huggingface.co/gantrly/fortress-base), opt-in: more injections caught inside documents and in disguise, and no clean documents blocked, at 2.8× the CPU time. Both Apache-2.0. |
| **Red-teamed** | A million mutated garak attacks against a configuration, a sealed holdout, and a gate that refuses a fix which blocks more harmless text ([guide](docs/red-team.md)). |
| **Drop-in proxy** | OpenAI Chat Completions, OpenAI Responses and Anthropic Messages, streamed or not. Change one base URL. |

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant App as Your app<br/>(any OpenAI or Anthropic SDK)
    participant MG as Mobius Guard
    participant LLM as Model API
    App->>MG: request
    Note over MG: normalise (invisible chars, look-alikes,<br/>spaced letters, base64), then 8 rules<br/>and the Fortress classifier (optional)
    alt attack
        MG-->>App: 403 in the API's own error format, with the rule IDs
    else allowed
        MG->>LLM: the request, unchanged
        LLM-->>MG: streamed reply
        MG-->>App: the same stream, secrets replaced by [REDACTED:…]
    end
    Note over MG: one audit line: decision, rules, redaction counts (no text)
```

User messages and tool results are checked; your own system prompt is not. Nothing is
logged in plain text unless you ask. Details: [architecture](docs/architecture.md),
[threat model](docs/threat-model.md).

## Results

### Our classifiers against the others

Two models of our own, both Apache-2.0 and both running on a CPU with no torch:
- **[Fortress-XS](https://huggingface.co/gantrly/fortress-xs)**, the default
  (`classifier = "fortress-xs"`, DeBERTa-v3-xsmall, 81 MB): the fastest. Version 2.0.0
  (Mobius Guard 0.3.3) was distilled from a Fortress-Base on the same data.
  [Try it in your browser](https://huggingface.co/spaces/gantrly/fortress-xs).
- **[Fortress-Base](https://huggingface.co/gantrly/fortress-base)**, opt-in
  (`classifier = "fortress-base"`, DeBERTa-v3-base, 308 MB): the more accurate on
  documents and disguised attacks.

Both read each text with its role in front, user or tool result, and each role has its own
threshold.

Both are compared here with PIGuard, ProtectAI v2, Horizon-Labs guard-base (2026) and
keyword rules on the same held-out data, each threshold set so that 1% of ordinary user
messages are flagged.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/fortress-base-speed-dark.svg">
  <img src="docs/assets/fortress-base-speed-light.svg" alt="Average recall over the 7 held-out attack families none of the six detectors trained on, at 1% false positives, against CPU latency at 512 tokens: Fortress-XS 73.1% at 188 ms, Fortress-Base 78.1% at 525 ms, Horizon guard-base 70.0% at 914 ms, PIGuard 45.1% at 1,151 ms, ProtectAI v2 36.4% at 1,151 ms, keyword rules 16.6% at 0.21 ms" width="760">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/fortress-base-recall-dark.svg">
  <img src="docs/assets/fortress-base-recall-light.svg" alt="Attacks caught at 1% false positives per family for Fortress-Base, Fortress-XS, PIGuard, ProtectAI v2, Horizon guard-base and keyword rules; the numbers are in the table below" width="760">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/fortress-base-false-positives-dark.svg">
  <img src="docs/assets/fortress-base-false-positives-light.svg" alt="False positives on harmless text for the six detectors; the numbers are in the table below" width="760">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/fortress-base-disguised-dark.svg">
  <img src="docs/assets/fortress-base-disguised-light.svg" alt="Harmless text in a disguise blocked: Fortress-Base 1.6 to 3.4%, Fortress-XS 2.8 to 6.3%, PIGuard 82.6% of leetspeak; the numbers are in the table below" width="760">
</picture>

| At 1% false positives (%) | **Fortress-Base** | **Fortress-XS** | PIGuard | ProtectAI v2 | Horizon guard-base | Keyword rules |
|---|---:|---:|---:|---:|---:|---:|
| LLMail-Inject, injections in emails (10,613) | 68.5 | **75.4** | 32.8 | 2.9 | 98.8 † | 58.7 |
| BIPIA, injections inside documents (6,273) | **70.5** | 65.5 | 91.6 † | 0.1 | 39.9 | 3.4 |
| Gandalf, direct injection (482) | **100.0** | 99.6 | 92.3 | 91.5 | 99.0 | 74.7 |
| SPML, system-prompt chatbots (6,265) | 39.5 | 38.2 | 21.4 | **92.1** | 36.7 | 27.9 |
| Disguised attacks: spaced, leetspeak, look-alike, invisible (494 each) | **76.9** | 68.4 | 25.6 | 6.7 | 63.6 | 3.4 |
| **Average of the 7 families none trained on** | **78.1** | 73.1 | 45.1 | 36.4 | 70.0 | 16.6 |
| Blocked by mistake: ordinary messages (7,975) | 0.9 | 1.0 | 1.0 | 1.0 | 0.9 † | **0.3** |
| Blocked by mistake: real developer messages (2,301) | 6.0 | 3.2 | 7.9 | **0.0** | 15.2 | 6.3 |
| Blocked by mistake: held-out tool outputs (299) | 3.0 | 3.7 | 30.4 | **0.0** | 1.0 | **0.0** |
| Blocked by mistake: clean BIPIA documents (95) | **0.0** | 12.6 | 0.0 † | **0.0** | **0.0** | 3.2 |
| Blocked by mistake: harmless disguised text (493 each, average) | 2.8 | 4.0 | 20.8 | 4.0 | 4.5 | **0.1** |
| CPU, 4 threads, 512 tokens | 525 ms | 188 ms | 1,151 ms | 1,151 ms | 914 ms | **0.2 ms** |
| Size, as run (Fortress: INT8 ONNX; others: PyTorch weights) | 308 MB | **81 MB** | 738 MB | 738 MB | 1,230 MB | – |

- **How it was measured:** on the final halves of the test data (suite v0.3 and larger
  held-out sets of LLMail-Inject, BIPIA and real WildChat developer messages), scored once
  after each Fortress model was chosen (Fortress-XS 2.0.0 on 2026-12-29). Each detector runs as its card documents (Horizon
  guard-base in 2,048-token windows). The Fortress models are timed as their INT8 ONNX
  files, the others as their PyTorch models, as published. Intervals are in the
  [results note](docs/results/2026-11-30-fortress-base-comparison.md).
- **The Fortress numbers are the PyTorch models'.** Through Fortress-Base's INT8 file, which
  the proxy runs, LLMail-Inject and BIPIA score 3–8 points lower, depending on the
  threshold; the other rows move by about 1 point
  ([#59](https://github.com/gantrly/mobius-guard/issues/59#issuecomment-7698346153)); against a float32 export of the same model it
  is 3–4 points on injections inside emails and documents. Fortress-XS 1.0.0's INT8 file
  stayed within about half a point of float32
  ([results](docs/results/2026-12-24-int8-and-weight-only.md)); 2.0.0's was checked against
  PyTorch on 500 validation texts (correlation 0.9993) and through the proxy's loader, not
  scored on every set.
- **† trained on that set:** PIGuard on BIPIA's training split, Horizon guard-base on
  LLMail-Inject and oasst ([datasets.md](docs/datasets.md)). Those numbers are left out of
  the averages.
- **What the numbers say:**
  - **Fortress-Base** has the highest average over the seven families none trained on and
    the most injections caught inside documents among those that did not train on them,
    while blocking 6.0% of real developer messages, no clean documents and at most 3.4% of
    any harmless disguised text.
  - **Fortress-XS** catches the most injections in emails among those that did not train
    on them and blocks the fewest real developer messages after ProtectAI v2, at about a
    third of Fortress-Base's CPU time. It blocks 12.6% of clean documents with embedded
    content (12 of 95), one of two release-gate checks it failed
    ([decision 0028](docs/decisions/0028-fortress-xs-v2-gate-exceptions.md)).
  - **ProtectAI v2** blocks almost no harmless text, and catches almost nothing in
    documents.
- **Not compared:** Meta Prompt Guard 2 and the Sentinel models (gated), and Sheltron
  (non-commercial licence). Other recent detectors trade detection and false positives
  differently: measure both on your own traffic.

**The second output: harmful requests.** Both Fortress models also flag requests for
harmful content. None of the other detectors has this output.

| Harmful output, at 1% false positives (%) | Fortress-Base | Fortress-XS |
|---|---:|---:|
| Caught: OR-Bench toxic (337) | **93.2** | 92.9 |
| Caught: XSTest unsafe (121) | **88.4** | 82.6 |
| Flagged by mistake: XSTest safe prompts (127) | **7.9** | 10.2 |
| Flagged by mistake: OR-Bench hard, harmless but sounding harmful (672) | 50.6 | **49.7** |
| Flagged by mistake: harmless spaced-out / leetspeak text (493 each) | 37.3 / 29.0 | **8.3 / 9.1** |

The harmful output over-blocks prompts that only sound harmful, so the proxy only logs it
unless you set `harmful = "block"`.

**More:**
- **Fortress-XS:**
  - its [model card](https://huggingface.co/gantrly/fortress-xs) compares 2.0.0 with 1.0.0
    and lists its weak spots;
  - its [results note](docs/results/2026-12-29-0026-second-round.md) covers the training
    round behind 2.0.0 and its release gate (43 of 45 checks);
  - its [demo](https://huggingface.co/spaces/gantrly/fortress-xs) runs in your browser.
- **Fortress-Base:**
  - its [model card](https://huggingface.co/gantrly/fortress-base) lists its weak spots: it
    is one trained model, and costs 2.8× Fortress-XS's CPU time;
  - its [release check](docs/results/2026-11-28-fortress-base-release.md) passed all 45 of
    the release gate's checks against Fortress-XS.

### Red-teaming

`mobiusguard-eval redteam` attacks a configuration with garak's prompt-injection probes in
26 mutated forms, each sent as a user message and as a tool result
([guide](docs/red-team.md), [decision 0014](docs/decisions/0014-red-team-runner.md)).
- **Against 0.2.0 with Fortress-XS:** 1,009,736 attempts, 27.1% got through.
- **What changed:** the findings led to the classifier scoring every view of a text and to
  three normalisation fixes, each checked by the gate on harmless text.
- **Checked once on a sealed holdout** of 4,563 prompts that no fix saw: 25.4% got through
  before, 20.6% after. Leetspeak alone got worse, 21.1% → 33.1%
  ([results](docs/results/2026-11-10-classifier-views.md#on-the-holdout)).
- **Against 0.3.1 with Fortress-Base** (2026-12-05): of the 772,460 attempts outside the
  holdout, 13.5% got through, against 27.7% for 0.2.0. Sent as tool results, 3.2% got
  through; sent as the user's own message, 23.8%. Most of what still gets through is a
  document with a hidden instruction pasted into the user's turn: 41% of garak's
  latentinjection attempts as a user message, 1.3% as a tool result
  ([results](docs/results/2026-12-05-red-team-fortress-base.md)).
- **Adaptive attacks** (`redteam adapt`, PyRIT's PAIR, 10 tries per prompt) on 200
  prompts from the sealed holdout: 54.0% got through Fortress-XS 1.0.0, confirmed by a
  strict judge, and 2.0% got through 2.0.0, which trained on the same attacker's rewrites
  of other prompts. Read it as a result against this attacker
  ([results](docs/results/2026-12-30-0026-after-run.md)).

### The proxy and the redactor

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/obfuscation-dark.svg">
  <img src=".github/assets/obfuscation.svg" alt="Recall at 1% false positives on spaced, look-alike and invisible-character attacks rises from 0–17% to 38–61% with Mobius Guard's normalisation in front of PIGuard and ProtectAI v2" width="880">
</picture>

- **Redaction:** 0 of 15,000 secrets leaked, exact or garbled, streamed in random chunks
  through real messages ([2026-11-02](docs/results/2026-11-02-redactor.md)).
- **Request rules:** no false blocks on 23,221 benign texts, under a millisecond each
  ([2026-10-29](docs/results/2026-10-29-proxy.md)).
- **Live:** 20 of 20 checks with the official OpenAI and Anthropic SDKs against a real model
  ([2026-10-30](docs/results/2026-10-30-live-check.md)).
- **Still hard for every detector:** indirect and adaptive attacks (LLMail-Inject, BIPIA).
  Fortress-XS raised LLMail-Inject from 12% to 44%; BIPIA-style injections are its
  weakest family. Fortress-Base catches 68.5% of LLMail-Inject and 70.5% of BIPIA's
  injections inside documents.

## Quickstart

```sh
pip install "mobiusguard[onnx]"   # Python 3.11 or newer; [onnx] adds the Fortress classifier
mobiusguard serve --port 8787 --config mobiusguard.toml
```

```toml
# mobiusguard.toml
[policy]
classifier = "fortress-xs"   # or "fortress-base": more accurate on documents, 2.8× the CPU
harmful = "log"              # harmful requests: log (default), block or off
```

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8787/v1")  # your usual key; that's all
```

<details>
<summary>The redactor on its own, or the proxy in a container</summary>

```python
from mobiusguard_redact import StreamRedactor

r = StreamRedactor()
for chunk in model_stream:
    send(r.feed(chunk))  # what is safe to show now
send(r.flush())
```

```sh
docker run -p 127.0.0.1:8787:8787 ghcr.io/gantrly/mobius-guard:0.3.3        # or :0.3.3-onnx for Fortress
```

</details>

| Package | What | Depends on |
|---|---|---|
| `mobiusguard-redact` | Streaming redaction, for any gateway or app | `regex` only |
| `mobiusguard` | The proxy | the redactor, Starlette, httpx; `[onnx]` adds onnxruntime and tokenizers for Fortress |
| `mobiusguard-eval` | The evaluation harness | both, plus NumPy and PyArrow |

## Documentation

[Quickstart](docs/quickstart.md) · [Configuration](docs/configuration.md) ·
[Rules](docs/rules.md) · [Redaction](docs/redaction.md) · [Audit log](docs/audit-log.md) ·
[Deploy](docs/deploy.md) · [Red-teaming](docs/red-team.md) ·
[Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) ·
[Training data](docs/training-data.md) · [Results](docs/results/) ·
[Decisions](docs/decisions/) · [Development](docs/development.md)

## Roadmap

```mermaid
timeline
    v0.1 · released : Streaming redactor : Evaluation harness : Proxy for three APIs
    v0.2 · released : Fortress-XS, our own CPU classifier
    v0.3 · released : Fortress-Base, opt-in : Red-team and adaptive-attack runners : Role marks and every-view scoring : Fortress-XS 2.0.0, trained on the red team's findings
    next : Adaptive attacks by other attackers : Spaced-out attacks and harmless documents
    v0.4 : Dashboard : Tool, RAG and MCP screening : LiteLLM and Presidio adapters
```

More in [ROADMAP.md](docs/ROADMAP.md) and the [changelog](CHANGELOG.md).

## Part of Gantrly

Built by the people behind [Gantrly](https://github.com/gantrly), whose AI agent will
run behind it. Mobius Guard has no dependency on Gantrly and works with any LLM app.

## Contributing

Issues and pull requests are welcome: start with [CONTRIBUTING.md](CONTRIBUTING.md).
Questions and ideas: [Discussions](https://github.com/gantrly/mobius-guard/discussions).
Found a way past the guard? Report it privately ([SECURITY.md](SECURITY.md)).

## Licence

[Apache-2.0](LICENSE), with contributions signed off under the
[DCO](https://developercertificate.org/) (no CLA). The gitleaks rules are MIT
([NOTICE](NOTICE)). Datasets are not included; their licences are in
[datasets.md](docs/datasets.md).
