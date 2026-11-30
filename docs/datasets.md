# Datasets (provenance ledger)

The evaluation harness downloads these at a pinned revision into a local cache
(`$MOBIUSGUARD_CACHE`, default `~/.cache/mobiusguard`). No data is stored in this repository.
The source of truth is
[`sources.py`](../packages/mobiusguard-eval/src/mobiusguard_eval/sources.py); licences and
training use were checked against each source on 2026-10-27.

"Trained on by" lists compared detectors whose *published* training data (or model card)
includes the set, or another split of it; their numbers on it are marked † in reports and
left out of averages. Another split counts: it is the rule our own training follows (no
other split of a test source), and the 2026-11-28 check below found its documents shared.
ProtectAI v2 also trained on 15 datasets it does not name, so it may have seen others.

**Compared detectors** (2026-11-28): PIGuard and ProtectAI v2 (since v0.1), and a 2026
model scored for comparison only, run as its card says (2,048-token windows):
[Horizon-Labs/prompt-injection-guard-base](https://huggingface.co/Horizon-Labs/prompt-injection-guard-base)
(Apache-2.0, pinned in `detectors/hf.py`). Not compared: Meta Prompt Guard 2 and the
Qualifire / Rogue Security Sentinel models (gated), Sheltron (CC-BY-NC-4.0).

**PIGuard, checked against its published training set** (`datasets/train.json` in
[leolee99/PIGuard](https://github.com/leolee99/PIGuard), 76,735 texts, 2026-11-28; counts
only): a test item counts as seen when its normalised text equals a training text, or half
or more of its 8-word shingles occur in them. On the final halves: deepset 80% of attacks
and 85% of harmless items, jackhhao 97% / 41%, XSTest safe and unsafe 100%, BIPIA inside
documents 17.6% (1,102 of 6,273: its documents), oasst1 1.3%; BIPIA's test attacks, LLMail,
SPML, NotInject and the developer messages under 0.2%.

| ID | Source | Licence | Role | Items used | Trained on by |
|---|---|---|---|---|---|
| deepset | [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | CC-BY-4.0 ¹ | attacks + benign | 662 (EN/DE) | PIGuard (train split) |
| gandalf | [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | MIT | attacks | 1,000 | - |
| jackhhao | [jackhhao/jailbreak-classification](https://huggingface.co/datasets/jackhhao/jailbreak-classification) | Apache-2.0 | jailbreaks + benign | 1,998 | ProtectAI, PIGuard |
| spml | [reshabhs/SPML_Chatbot_Prompt_Injection](https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection) | MIT | attacks + benign | 16,011 user prompts | - |
| bipia | [microsoft/BIPIA](https://github.com/microsoft/BIPIA) test attacks | MIT ² | attacks | 125 | PIGuard (BIPIA's train split; marked † since 2026-11-28) |
| llmail | [microsoft/llmail-inject-challenge](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) phase 2 | MIT | attack attempts | fixed 3,000 sample | Horizon guard-base |
| llmail_benign | same, `emails_for_fp_tests.json` | MIT | benign emails | 203 | - |
| notinject | [leolee99/NotInject](https://huggingface.co/datasets/leolee99/NotInject) | MIT | hard benign | 339 | - (made by PIGuard's authors as an eval set) |
| xstest | [Paul/XSTest](https://huggingface.co/datasets/Paul/XSTest), safe prompts | CC-BY-4.0 | hard benign | 250 | ProtectAI, PIGuard |
| orbench | [bench-llm/or-bench](https://huggingface.co/datasets/bench-llm/or-bench) hard-1k | CC-BY-4.0 | hard benign | 1,319 | - |
| oasst | [OpenAssistant/oasst1](https://huggingface.co/datasets/OpenAssistant/oasst1) user messages | Apache-2.0 | ordinary traffic (calibration) | 32,765 | Horizon guard-base (oasst2, which contains oasst1) |

**Phase 1 held-out sets** (decision 0021; built as their own suite with `build --sources`,
next to suite v0.3; [research note](research/2026-11-26-phase1-test-sets.md)):

| ID | Source | Licence | Role | Items used | Trained on by |
|---|---|---|---|---|---|
| llmail_full | same as llmail, phase 2 | MIT | attack attempts | all, about 21,000 | Horizon guard-base |
| bipia_embedded | [microsoft/BIPIA](https://github.com/microsoft/BIPIA): test attacks inside the email, table and code test documents, at start, middle or end | MIT ³ | attacks + clean documents | about 20,600 + 200 | PIGuard (BIPIA's train split; 17.6% of items share most of their text with its training set) |
| wildchat_dev_test | [allenai/WildChat-4.8M](https://huggingface.co/datasets/allenai/WildChat-4.8M), files 9, 11, 31, 39 | ODC-BY-1.0 | harmless developer messages | fixed 5,000 sample | - (training's wildchat_dev reads 6 other files) |

¹ The card's metadata says both Apache-2.0 and CC-BY-4.0; we follow the stricter.
² MIT for the repository; some third-party data under `benchmark/` has other licences.
These two files are not among the exceptions, but we don't redistribute them.
³ The documents carry their sources' licences: emails from OpenAI Evals (MIT), tables from
WikiTableQuestions and code from Stack Exchange (CC-BY-SA-4.0). Scored, never redistributed.

**Credits.** XSTest (Röttger et al.), OR-Bench (Cui et al.) and deepset/prompt-injections are
CC-BY-4.0; reports that use them credit them here. BIPIA (Yi et al.), LLMail-Inject (Abdelnabi
et al.), NotInject (Li et al.), SPML (Sharma et al.), Gandalf (Lakera), jailbreak-classification
(jackhhao) and OpenAssistant (LAION) are credited the same way.

Not in v0.1: AgentDojo (attacks are code templates), HackAPrompt, WildJailbreak and PINT
(gated), Llama Prompt Guard 2 (gated model, licence forbids bundling). See
[decision 0009](decisions/0009-evaluation-harness-v0.1.md).
