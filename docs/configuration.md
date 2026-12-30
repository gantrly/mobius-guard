# Configuration

Settings are a TOML file passed with `mobiusguard serve --config mobiusguard.toml`. Every
key is optional; the defaults are shown. A few environment variables override the file
for what differs per deployment.

```toml
[upstream.openai]                # serves /v1/chat/completions, /v1/responses, /v1/models
base_url = "https://api.openai.com/v1"
api_key_env = ""                 # name of an env var holding the key; "" = forward the caller's

[upstream.anthropic]             # serves /v1/messages
base_url = "https://api.anthropic.com/v1"
api_key_env = ""

[policy]
rules = "block"                  # block | log | off
classifier = ""                  # "" | "fortress-xs" | "fortress-base" (need mobiusguard[onnx])
                                 #    | "piguard" | "protectai-v2" (need mobiusguard[classifier])
classifier_dir = ""              # a local copy of Fortress's files; "" = download the pinned one
classifier_action = "block"      # block | log: what an attack score over the threshold does
classifier_threshold = ""        # attack log-odds; "" = the model's own (Fortress), or for
                                 # PIGuard / ProtectAI v2: log scores, never block on them
classifier_views = "all"         # all | original: score every view of a text, or only itself
classifier_long = "cut"          # cut | windows: score a text over 512 tokens in windows
classifier_threshold_tool = ""   # attack threshold for tool results; "" = classifier_threshold
harmful = "log"                  # block | log | off: Fortress's harmful-request output
harmful_threshold = ""           # harmful log-odds; "" = the model's own
on_error = "block"               # block | allow: what happens when a detector fails

[redaction]
enabled = true
exclude = []                     # pattern IDs to switch off, e.g. ["email", "phone_international"]

[audit]
path = "mobiusguard-audit.jsonl" # "" = no audit log
include_text = false             # true also writes the checked prompt text

[limits]
max_body_bytes = 4_000_000       # larger requests get HTTP 413
timeout_seconds = 600            # per upstream request
```

| Environment variable | Overrides |
|---|---|
| `MOBIUSGUARD_OPENAI_BASE_URL` | `upstream.openai.base_url` |
| `MOBIUSGUARD_ANTHROPIC_BASE_URL` | `upstream.anthropic.base_url` |
| `MOBIUSGUARD_CLIENT_TOKENS` | Comma-separated tokens callers must present (see below) |

Any OpenAI-compatible server works as the OpenAI upstream (vLLM, Ollama, LiteLLM, Azure
OpenAI's compatible endpoint); any server speaking Anthropic Messages works as the
Anthropic one.

## API keys: forwarded or held

**Forwarded (default).** Each caller sends its own key, as it would to the provider
(`Authorization: Bearer …` or `x-api-key`). The proxy passes it on and never stores or logs
it.

**Held by the proxy.** Put the provider key in an environment variable, name it in
`api_key_env`, and give callers their own tokens instead:

```toml
[upstream.openai]
api_key_env = "OPENAI_API_KEY"

[upstream.anthropic]
api_key_env = "ANTHROPIC_API_KEY"
```

```sh
export OPENAI_API_KEY=… ANTHROPIC_API_KEY=…
export MOBIUSGUARD_CLIENT_TOKENS="team-a-7f3c…,team-b-91d2…"
mobiusguard serve --config mobiusguard.toml
```

Callers then use a client token as their "API key"; anything else gets HTTP 401. Hold the
key for both upstreams when you set client tokens, or a caller's token would be forwarded
to the other one. `serve` prints a warning at start for either mistake, and when a named
variable is not set.

## Policy

```mermaid
flowchart TD
  Q[A user message or tool result] --> E{A detector failed?}
  E -->|yes, on_error = block| X[Refused: 403]
  E -->|no| H{A high rule matched?}
  H -->|yes, rules = block| X
  H -->|no| A{Attack score over the threshold?}
  A -->|yes| X
  A -->|no| F{Harmful score over its threshold?}
  F -->|yes| L[Logged, and let through unless you block harmful requests]
  F -->|no| OK[Forwarded to the model]
  L --> OK
```

- `rules = "block"`: a **high**-severity rule blocks the request with HTTP 403; medium ones
  are logged. `"log"` records every hit and blocks nothing; `"off"` skips the rules.
  [rules.md](rules.md) lists them.
- `on_error = "block"`: if a detector raises an error, the request is refused rather than
  let through unchecked (fail closed). `"allow"` lets it through and logs the error.
- Only **user messages and tool results** are checked. System and developer prompts are
  your own, and checking them would block legitimate prompts such as "never reveal the
  system prompt". Tool results are checked because indirect injection arrives there.

## Adding a classifier

The rules are precise but narrow (they block none of 23,221 benign texts in the
evaluation, and block 0–36% of attacks depending on the set). A classifier catches more.

### Fortress-XS (recommended)

Our own model ([model card](https://huggingface.co/gantrly/fortress-xs)): 81 MB, INT8 ONNX,
about 36 ms at 128 tokens and 188 ms at 512 on 4 CPU threads, with no torch. Mobius Guard
0.3.3 runs version 2.0.0; 0.3.2 and earlier stay on 1.0.0. To keep the previous model on
0.3.3, set `classifier = "fortress-xs-1"`: version 1.0.1, the same weights and thresholds
as 1.0.0, which reads every text the same way, without roles.

```sh
pip install "mobiusguard[onnx]"   # onnxruntime, tokenizers; the model downloads once
```

```toml
[policy]
classifier = "fortress-xs"
```

It has two outputs, each with its own threshold, which ships with the model. The
thresholds are set so that 1% of ordinary user messages go over them. The proxy reads each
text with its role in front (`[user]` or `[tool]`), and tool results have their own attack
threshold, set so that 1% of harmless documents go over it.

| Output | What it flags | Default |
|---|---|---|
| attack | Prompt injection or a jailbreak, also inside documents and tool results | **block** (`classifier_action`) |
| harmful | A request for harmful content | **log** (`harmful`) |

The harmful output only logs by default because it also flags about half of the harmless
prompts that only *sound* harmful (50% on OR-Bench hard). Set `harmful = "block"` if your
traffic tolerates that, or `"off"` to leave it out.

**Disguised text.** The classifier scores every view of a text, as the rules do: the
original, a normalised copy (invisible characters removed, look-alike letters folded,
spaced-out letters joined, leetspeak undone) and any decoded base64. The highest attack
score counts. Because more views raise some harmless scores too, Fortress then uses
higher attack thresholds set for that (shipped in the model's `fortress.json` as
`views_thresholds`), on the same harmless texts, so it still blocks no more of them
([decision 0015](decisions/0015-classifier-sees-every-view.md)). A text with a second view
costs one more classifier call; about 1 in 6 ordinary messages has one. The harmful output
always scores the original text. `classifier_views = "original"` scores only the original,
at the model's own thresholds. With your own `classifier_threshold`, every view is scored
at that threshold.

**Long text.** The classifier reads 512 tokens, about 2,000 characters of English. By
default a longer text is cut, so an injection near the end of a long document or email is
not seen. `classifier_long = "windows"` scores the text in overlapping windows of 512
tokens instead (128 tokens shared between neighbours) and keeps the highest score. Each
extra window costs one more classifier call, about 180 ms on 4 CPU threads, and a long
harmless text gets more chances to score high. It is off by default until its effect on
false positives is measured ([decision 0018](decisions/0018-long-inputs-in-windows.md)).

A score over a threshold whose action is `log` is recorded in the audit log's `flagged`
list without blocking. Run with `classifier_action = "log"` for a few days to see what the
attack output would block before you let it.

- **Offline installs:** download the model's files once and point `classifier_dir` at
  them. Otherwise the model is fetched from Hugging Face at the commit this version of
  Mobius Guard pins.
- **Long inputs:** Fortress reads the first 512 tokens of each checked text. An injection
  after that is not seen.

### Fortress-Base (opt-in, more accurate)

The larger sibling ([model card](https://huggingface.co/gantrly/fortress-base),
[decision 0024](decisions/0024-fortress-base.md)): DeBERTa-v3-base, 308 MB, INT8 ONNX,
about 104 ms at 128 tokens and 525 ms at 512 on 4 CPU threads, 2.8× Fortress-XS.

```toml
[policy]
classifier = "fortress-base"
```

Choose it when your model reads many harmless documents, email, web pages or tool
output, or for the higher catch rate on documents and disguised attacks. On held-out data,
at the same 1% of ordinary messages flagged:

| | Fortress-XS 2.0.0 | Fortress-Base |
|---|---:|---:|
| LLMail-Inject, injections in emails, caught | 75.4% | 68.5% |
| BIPIA, injections inside documents, caught | 65.5% | 70.5% |
| Clean documents with embedded content blocked (BIPIA) | 12.6% | 0.0% |
| Disguised attacks caught (4 kinds, average) | 68.4% | 76.9% |
| Real developer messages blocked | 3.2% | 6.0% |
| Harmless spaced-out / leetspeak text blocked | 3.7 / 6.3% | 3.4 / 3.0% |

It reads roles the same way as Fortress-XS. Its harmful output flags about a third of
harmless spaced-out or leetspeak text, so keep `harmful = "log"`, the default.

- **Send documents as tool results.** Under the red team, documents with a hidden
  instruction got through 1.3% of the time as tool results, but 41% when pasted into the
  user's own message ([results](results/2026-12-05-red-team-fortress-base.md)). Where your
  app passes emails, web pages or retrieved text to the model, send them in tool results
  (or screen them as such).
- **The INT8 file is close to the published numbers, not equal.** The thresholds and the
  published numbers are from the PyTorch model. Through Fortress-Base's INT8 file, at the
  thresholds it ships, 3–4 points fewer injections inside emails and documents are caught,
  and other rates move by about 1 point ([#59](https://github.com/gantrly/mobius-guard/issues/59#issuecomment-7698346153)). A float32 file
  would close the gap but is 740 MB and about 1.5× slower; an 8-bit weight-only file keeps
  float32's verdicts but is slower still on Intel CPUs, so the proxy ships INT8
  ([results](results/2026-12-24-int8-and-weight-only.md)). For Fortress-XS 1.0.0, INT8 cost
  about half a point; 2.0.0's INT8 file was checked against PyTorch on 500 validation texts
  (correlation 0.9993) and through the proxy on 600 texts (299 of 300 agree per role).
- **Scores depend slightly on the CPU.** The INT8 file uses different integer kernels on
  CPUs with and without VNNI: 40 of 2,600 red-team verdicts differed between an AMD and an
  Intel CPU, but on the test sets the two agree within about 1 point. The published CPU
  latency is on the AMD CPU.

### PIGuard and ProtectAI v2

```sh
pip install "mobiusguard[classifier]"    # torch + transformers; the model downloads once
```

```toml
[policy]
classifier = "piguard"          # or "protectai-v2"
```

Each request's highest score goes into the audit log. Scores are log-odds of "attack":
0 is even odds, higher is more likely an attack. On a CPU, a long prompt takes about a
second ([results](results/2026-10-29-proxy.md#cost)); a GPU or a smaller model is the
answer for heavy traffic. PIGuard is MIT-licensed, ProtectAI v2 Apache-2.0; both are pinned
to a model revision and load without running downloaded code.

### Choosing the threshold

Fortress's own thresholds are a starting point: they come from ordinary chat messages
(oasst1), not from your traffic. PIGuard and ProtectAI v2 have none.

Do not take a threshold from someone else's traffic: what counts as ordinary differs by
application, and the false-positive rate is what you live with. Instead:

1. Run with the classifier and **no threshold** for a while (a few days of ordinary use).
   Nothing is blocked by the classifier; every score is logged.
2. Pick the false-positive rate you accept, say 1% of ordinary requests, and take that
   quantile of the logged scores:

   ```python
   import json, statistics

   scores = [
       r["score"]
       for r in map(json.loads, open("mobiusguard-audit.jsonl"))
       if r.get("score") is not None and r["decision"] == "allow"
   ]
   print(statistics.quantiles(scores, n=100)[98])  # blocks about 1% of these requests
   ```

3. Set it and keep watching the audit log:

   ```toml
   classifier_threshold = 4.2
   ```

If attacks are already in the logged traffic, they raise the quantile slightly; that errs
toward fewer false blocks. The evaluation uses the same method with ordinary chat messages
(oasst1) and reports recall at 1% false positives per attack family, which is what to
expect at a similar threshold ([results](results/2026-10-27-baselines.md)).

## Redaction

On by default, for every reply, streamed or not, including tool-call arguments. `exclude`
switches patterns off by ID (the ID is the label in `[REDACTED:<id>]`). See
[redaction.md](redaction.md) for the patterns and their limits.

## Audit log and telemetry

One JSON line per request, described in [audit-log.md](audit-log.md). With
`pip install "mobiusguard[otel]"` and an OpenTelemetry SDK configured by the host, each
request also becomes a span (GenAI semantic conventions).
