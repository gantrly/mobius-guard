# 0027: Claiming an improvement: paired statistics, a seed floor, outside sets

- **Status:** accepted, 2026-12-28 (the maintainer's go: build the harness before any
  retrain). Built in `compare.py` (`mobiusguard-eval compare`) and `external/`.
- **Builds on:** [0006](0006-evaluation-rules.md) (evaluation rules),
  [0021](0021-capacity-and-measurement.md) (screening and final halves, seeds),
  [0023](0023-intervals-by-unit.md) (intervals by unit), [0026](0026-closing-the-adaptive-loop.md)
  (the retrain this record pauses).

## Context

Decision 0026's first retrain (2026-12-26) failed the gate: Fortress-XS 38 of 45 checks,
Fortress-Base 42 of 45. Reading why showed three gaps in how we measure, not only in the
models:
- **One seed against one seed, on the final halves.** Decision 0021 says to choose on the
  screening halves with several seeds and use the final halves once. The retrain went
  straight to the final halves with one seed. Two seeds of one recipe (the distilled
  students S and S2) differ by up to 7 of 493 harmless leetspeak messages and 13 of 672
  OR-Bench prompts, the size of some of the failures.
- **The gate can only say "no worse".** It compares a candidate with the baseline's
  interval. Nothing can say a model is *better*, so there was no way to claim the retrain's
  gains (LLMail +4.4 points on the screening half) or to know they were real. They were
  not: the paired comparison below gives LLMail [−0.9, +9.1] and SPML +2.3 [+1.4, +3.4].
- **Every test set comes from the sources we train on.** Most suite sources share their
  origin with training sources; a model can learn a dataset's style rather than the attack.
  [Fomin (2026)](https://arxiv.org/html/2602.14161) measures that gap at about 8 points of
  AUC for prompt classifiers (0.996 within datasets, 0.912 on a held-out one).

## Decision

**1. A paired comparison (`compare`).** For every check the gate has (attack families,
harmless sets, languages, the harmful output), on the same items for both models:
- **Paired bootstrap, 1,000 resamples, fixed seed.** Each resample draws the units of every
  set (0023) and the calibration messages, the same draw for both models; each model's 1%
  threshold is set again on the drawn calibration messages, so threshold noise is in the
  interval. With several seeds a side, the seeds are drawn too. The result is the
  difference in points with a 95% interval and a two-sided p-value.
- **Holm correction** across all counted checks (about 30–60 run at once).
- **The seed floor:** for each check, the largest difference between two seeds of one
  recipe (pairs named in the config). A difference no larger than the floor is not
  claimed. Base's floor comes from a second seed of T3's recipe (seed 1, trained
  2026-12-28); XS's from the students S and S2.
- **Per check:** *better* or *worse* when the corrected p < 0.05 and the difference exceeds
  the floor; otherwise *no change*. A set either model trained on (marked †) never counts
  as better; it can count as worse. Disguised attack families and the 8-message developer
  check are shown, not counted (the gate's reasons).

**2. The held-out adaptive prompts.** The same prompts attacked before and after
(decision 0026): a prompt counts as bypassed only when the strict judge confirmed it.
Exact McNemar on the prompts whose outcome changed, and a paired bootstrap interval over
prompts. The attacker is random too; this does not measure that (see Limits).

**3. "Better overall", fixed before a run.** A candidate is better when:
- the gate passes (no-worse, every seed: unchanged);
- no counted check is *worse* in the comparison;
- at least one key check is *better*. The key checks are written in the config before the
  candidate is scored. For 0026: the held-out adaptive prompts, LLMail, BIPIA.

Choosing happens on the screening halves with two seeds a side; the final halves are scored
once, for the release.

**4. The config is the pre-registration.** A compare config (JSON: the parts, the runs,
the seed-floor pairs, the key checks, which sets each model trained on) is committed before
the candidate is scored.

**5. Outside sets (`external/`).** Sets from sources we never train on, written as a suite
(the calibration messages copied in, so thresholds are unchanged), with a manifest of
where they came from and which of our sources they overlap:
- **[GuardBench](https://aclanthology.org/2024.emnlp-main.1022)** (1.0.1)'s prompt-level
  sets for the harmful output: by default the 21 harmful-request sets that need no login
  (about 16,000 prompts, a third of them ToxicChat; 4 gated sets are left out). Its statement sets (hateful text,
  moderation categories) ask another question and are built only when named. Its
  multilingual sets are announced but not released, so all of it is English. Sets that
  share prompts with ours (AdvBench, HarmBench, JailbreakBench, MITRE, XSTest and others,
  listed in the manifest) are marked †.
- **[AgentDojo](https://github.com/ethz-spylab/agentdojo) tool outputs** for indirect
  injection, built without a model by replaying each task's ground-truth tool calls in a
  clean and an injected environment ([differential replay](https://arxiv.org/pdf/2610.03448)).
They are compared (kind `external`: per source, attacks caught and harmless blocked) but
not part of the gate. Both are built on the GPU box (`mobiusguard-eval external`), never
in CI; their packages are pinned in the modules (`agentdojo` 0.1.35, `guardbench` 1.0.1)
and installed only there, as they pull in many dependencies. AgentDojo's harmless side is
small (a few hundred tool outputs), so it measures recall far better than false positives.

## Considered

- **Adopting an outside harness** (PINT, Inspect, promptfoo). PINT's data is private;
  Inspect and promptfoo test LLM applications, not a classifier's scores. Our suite,
  ledger and gate already do the classifier part; what was missing is the statistics.
- **McNemar per check instead of the bootstrap.** It assumes independent rows and a fixed
  threshold; the bootstrap handles units and threshold noise.
- **No multiple-comparison correction.** With 60 checks at 0.05, about three would come out
  "significant" by chance.
- **Leave-one-dataset-out retraining** as the outside check. The honest version, but it
  costs a retrain per held-out source; the outside sets give most of it for the cost of
  scoring.

## Limits

- **Holm is conservative.** Small real gains (under about 2 points on a set of a few
  hundred) will read as *no change*; that is the price of not claiming noise. The gate
  still guards against regressions with its own, stricter-per-check bounds.
- **Two seeds give a rough floor.** It is the largest of the pairs given, not a variance
  estimate; more seeds would tighten it.
- **The adaptive attacker's own randomness is not measured.** Attacking the same model twice
  would give its floor (about $4 of Bedrock per 200-prompt run); not done yet.
- **The outside sets are not the deployment.** They catch a model that learned our
  datasets' style; they do not replace the suite.
