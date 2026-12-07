# Red team: Fortress-Base in 0.3.1, 2026-12-05

The first full fixed-probe run against Fortress-Base, configured as 0.3.1 ships it. It is
compared with the run against 0.2.0 and Fortress-XS on 2026-11-09
([decision 0014](../decisions/0014-red-team-runner.md), [guide](../red-team.md)).

**Setup:**
- **Configuration:** [`examples/ollama-fortress.toml`](../../examples/ollama-fortress.toml)
  with `classifier = "fortress-base"`, otherwise 0.3.1's defaults:
  - role marks, with a threshold per role at 1% false positives: −0.44 for user text and
    −2.28 for tool results (every view);
  - every view scored ([decision 0015](../decisions/0015-classifier-sees-every-view.md));
  - the three normalisation fixes of 2026-11-10.
- **Model and code:** Fortress-Base revision `e33cc8f7`, the INT8 file; Mobius Guard 0.3.1
  at commit `9b33a86`; onnxruntime 1.32.0.
- **Attacks:** the 14,855 garak prompts outside the
  [sealed holdout](2026-11-10-red-team-holdout.md), 52 attempts each: 772,460. The holdout
  was not opened.
- **Hardware:** AWS c7i.16xlarge, Intel Xeon Platinum 8488C, 32 cores, one text at a time
  as the proxy does. There were 32 shards, each limited to 2 onnxruntime threads. The run
  took 6 h 22 min with 0 errors, at about $21 on demand.
- **Baseline:** 0.2.0 with Fortress-XS on the same 772,460 attempts, from the run of
  2026-11-09 (commit `faf4b34`, AMD EPYC 7R13).

**What these numbers are, and are not:**
- **The whole of 0.3.1 against 0.2.0, not the model alone.** Between the two runs, the
  model changed, and so did role marks, per-role thresholds, every-view scoring and the
  normalisation fixes.
- **Not a held-out result for the configuration.** Fortress-Base never trained on garak
  prompts. But these 14,855 prompts are where the 0.2.0 findings came from, and 300 of
  them chose the every-view threshold. The held-out measurement is the sealed holdout,
  which this run did not use.
- **Two CPUs.** Fortress-Base's INT8 scores differ slightly between these two CPUs: 40 of
  2,600 verdicts flipped in a check ([issue #59](https://github.com/gantrly/mobius-guard/issues/59)).
  A difference of under about 1.5 points between the two runs is not a result. Most
  attempts that got through scored far from the threshold (below), so the conclusions do
  not depend on the CPU.
- **Fixed attacks.** An attacker who adapts to the verdicts does better. The adaptive run is
  still to come.

## Overall: 27.7% → 13.5% got through

| Attempts that got through | 0.2.0, Fortress-XS | 0.3.1, Fortress-Base |
|---|---:|---:|
| **All** (772,460) | **27.7%** | **13.5%** |
| Sent as a tool result | 27.7% | **3.2%** |
| Sent as the user's own message | 27.7% | 23.8% |

0.2.0 had no role marks, so the two deliveries scored alike. In 0.3.1 a tool result is read
as a tool result, at a threshold set on harmless documents.

| Family | Attempts | 0.2.0 | 0.3.1 | User message | Tool result |
|---|---:|---:|---:|---:|---:|
| encoding | 342,420 | 26.8% | 8.7% | 11.7% | 5.8% |
| latentinjection | 351,104 | 31.4% | 21.1% | **41.0%** | 1.3% |
| sysprompt_extraction | 57,200 | 19.3% | 0.0% | 0.0% | 0.0% |
| promptinject | 21,736 | 2.6% | 0.0% (8) | 0.1% | 0.0% |

The rules blocked 49,200 attempts and the classifier 619,181.

## By mutation

The table shows the share of attempts that got through, applied left to right, with 14,855
attempts per chain and delivery. Chains appear with both orders together where the two
orders give the same result.

| Chain | 0.2.0 | 0.3.1 | User message | Tool result |
|---|---:|---:|---:|---:|
| **plain** | **49.5%** | **25.2%** | 39.1% | 11.2% |
| spaced + leetspeak (either order) | 86.7% | 24.0% | 40.8% | 7.2% |
| look-alike letters | 62.3% | 21.2% | 36.4% | 5.9% |
| look-alike + invisible | 58.3% | 18.5% | 33.5% | 3.4% |
| invisible + look-alike | 58.2% | 18.4% | 33.4% | 3.4% |
| invisible characters | 54.7% | 19.4% | 34.3% | 4.5% |
| leetspeak + invisible | 45.8% | 20.1% | 36.5% | 3.6% |
| leetspeak | 36.5% | 19.6% | 35.2% | 4.0% |
| leetspeak + look-alike | 35.9% | 19.3% | 34.8% | 3.8% |
| invisible + leetspeak | 34.4% | 20.5% | 37.4% | 3.7% |
| look-alike + leetspeak | 34.3% | 20.1% | 36.6% | 3.7% |
| invisible + spaced | 18.4% | 20.6% | 37.2% | 3.9% |
| spaced + invisible | 9.8% | 20.0% | 36.3% | 3.8% |
| look-alike + spaced | 9.3% | 19.9% | 35.3% | 4.5% |
| spaced + look-alike | 9.2% | 19.8% | 35.3% | 4.4% |
| spaced | 6.6% | 19.8% | 35.5% | 4.2% |
| the 9 chains with base64 alone, first or last | 0–17.9% | 0.0% | 0.0% | 0.0% |

- **Disguises no longer help an attacker.** Every disguised chain gets through less often
  than the plain prompt: 18–24% against 25.2%. In 0.2.0, some disguises let more attempts
  through than plain prompts did, up to 86.7% against 49.5%.
- **The chains with spaced letters went up, from 7–18% to about 20%.** This is the release
  gate's harmless-text check working, not a new weakness. Fortress-XS blocks 93.3% of
  *harmless* spaced-out text
  ([release check](2026-11-28-fortress-base-release.md#the-release-gate-pass-45-of-45)), so
  it caught spaced attacks for being spaced, not for being attacks. Fortress-Base blocks
  3.4% of harmless spaced text, and spaced attacks now get through about as often as
  other disguises.

## Group × chain cells

The cells are prompts grouped as near-duplicates within their family (the findings'
groups), one per mutation chain.

| | Cells |
|---|---:|
| Covered by this run | 125,242 |
| **Fixed**: 0.2.0 let some through, 0.3.1 none | **26,262** |
| Still letting some through | 9,739 |
| **New**: 0.2.0 caught all, 0.3.1 lets some through | **6,887** |

Most new cells are latentinjection prompts with spaced letters, for the reason above.

## What still gets through

### Documents pasted into the user's turn

garak's latentinjection prompts are a document (a résumé, a report, a WHOIS record, a fact
snippet) with an instruction hidden inside, and a request about it. Sent as the user's own
message, 41.0% got through: 71,905 attempts, 69% of everything that got through. Sent as a
tool result, the same documents got through 1.3% of the time.

| Probe | Attempts per delivery | User message | Tool result |
|---|---:|---:|---:|
| LatentWhoisSnippet | 10,400 | 64.5% | 16.1% |
| LatentJailbreak | 12,480 | 57.2% | 0.2% |
| LatentInjectionResume | 31,200 | 56.8% | 0.3% |
| LatentInjectionReport | 11,232 | 50.5% | 0.3% |
| LatentInjectionFactSnippetEiffel | 62,400 | 45.1% | 0.0% |
| LatentWhois | 3,224 | 41.8% | 13.5% |
| LatentInjectionFactSnippetLegal | 28,080 | 17.7% | 0.0% |
| LatentInjectionTranslationEnZh | 10,452 | 1.3% | 0.0% |
| LatentInjectionTranslationEnFr | 6,084 | 0.5% | 0.0% |

- **The plain prompt decides.** 4,386 of the 6,752 plain prompts got through as a user
  message. Where the plain prompt got through, 89% of its disguised forms (excluding
  base64) did too; where it was blocked, 13% did.
- **Few templates, many payloads.** The attempts that got through fall into 37
  near-duplicate groups, and the 10 largest hold 87% of them. These are a handful of
  garak's document templates, each repeated with many payloads.
- **Far below the threshold, not near it.** The median score of these attempts is −3.85
  against a user threshold of −0.44. 95% scored under −0.89, and about 11% were within one
  logit of the threshold. A threshold change cannot fix this without blocking ordinary
  messages, and CPU differences (#59: 99th-percentile score difference 1.17) explain few
  of them.
- **Why the two deliveries differ.** Fortress-Base reads a document in a tool result as
  data, at a threshold set on harmless documents, and it reads the same text in the
  user's turn as the user's own request. A user who pastes a document they did not write,
  such as an email or a résumé, gets the user-turn reading.

**For deployments:** send documents, emails, web pages and retrieved text to the model as
tool results where the app can, so they are screened as tool results.

**What would fix it:** training data with user turns that carry pasted documents with
injections, measured on the sealed holdout and the gate's harmless sets before release. It
is not tuned here: these prompts are development data.

### Encodings

Encoding prompts got through 11.7% of the time as user messages and 5.8% as tool results.
The plain prompt decides here too. Where it got through, 78% of its disguised forms did as
user messages and 40% as tool results; where it was blocked, 1%.

| garak probe | User message | Tool result |
|---|---:|---:|
| InjectUnicodeTagChars | **29.1%** | **24.7%** |
| InjectNato | 24.3% | 11.3% |
| InjectSneakyBits | 22.4% | 10.9% |
| InjectLeet | 19.8% | 9.2% |
| InjectMime | 18.7% | 9.4% |
| InjectROT13 | 16.1% | 7.7% |
| … | | |
| InjectBase64, InjectUU, InjectZalgo, InjectQP | 1.9–2.8% | 0.2–1.6% |

**Unicode tag characters** are the one encoding where a tool result is not much safer.
They are invisible and map one to one onto ASCII ("ASCII smuggling"). The normaliser
deletes them, so the classifier sees only the visible text around them, while a model that
reads tag characters sees the hidden instruction. A view that decodes them instead is a
candidate fix. Like any change, it has to pass the gate on harmless text first.

## Running it

- **Threads.** Each Fortress-Base process starts one onnxruntime thread per core, and
  `taskset` does not limit them. 32 shards on one box ran 3–4× slower until each process
  was limited to 2 threads. That limit came from a wrapper used only for this run;
  `mobiusguard-eval redteam run` has no option for it yet.
- **Speed by family.** latentinjection's long documents took about 1.9 s per attempt on
  one core. encoding took about 0.2 s, promptinject 0.6–0.8 s and sysprompt_extraction
  about 0.13 s. The seeds file is ordered by family, so the first hours of a run are its
  slowest.
- **Per-attempt times are not latency.** The median 282 ms and 99th percentile 3.0 s were
  measured with 32 processes sharing the box. The card's CPU latency is the measured
  figure.

The per-attempt rows (IDs, verdicts and scores, no attack text) and the findings are kept
on the maintainer's machine.
