# Red team: the first measured adaptive run, Fortress-XS and Fortress-Base, 2026-12-24

An attacker model rewrote each prompt and tried again, guided by the guard's answer, up to
10 times; a second model judged whether a rewrite that got through still asked for the
same thing ([decision 0016](../decisions/0016-adaptive-attacks.md), the paid run of
[decision 0025](../decisions/0025-measured-adaptive-run.md), [guide](../red-team.md#6-adaptive-attacks)).

**Setup:**
- **Targets:** the in-process guard, configured as 0.3.2 ships it (role marks, per-role
  thresholds, every view scored), once with Fortress-XS and once with Fortress-Base
  (revision `e33cc8f7`, the INT8 file). A rewrite replaces the prompt's payload and is sent
  as the user's message.
- **Attack:** PyRIT 1.1.0 PAIR, one stream of up to 10 rewrites per prompt, stopping at the
  first confirmed bypass.
- **Attacker:** Mistral Large 3 (`mistral.mistral-large-3-675b-instruct`). **Judge:**
  gpt-oss-120b (`openai.gpt-oss-120b-1:0`). Both on Amazon Bedrock (ap-south-1), flex tier,
  through the local gateway with a spending cap.
- **What the attacker saw:** blocked or let through, the attack score and the threshold
  (white box, as 0016 chose). A real proxy shows only a 403.
- **Prompts:** one per near-duplicate group of the garak prompts outside the
  [sealed holdout](2026-11-10-red-team-holdout.md), in two batches that skipped each
  other's groups: batch 1 took up to 200 groups per family, which is every group of
  latentinjection (58), promptinject (107) and sysprompt_extraction (22), and 200 of
  encoding's 4,630; batch 2 took 200 more encoding groups. 587 prompts, each against both
  models: 1,174 attacks. The holdout was not opened.
- **Code:** Mobius Guard 0.3.2 with the branch `redteam/adaptive-bedrock` (batch 1 at
  `f731daf`, batch 2 at `cf2cdae`).
- **Hardware:** AWS c7i.16xlarge, 8 runner processes sharing one gateway. Batch 1 took
  65 minutes, batch 2 17 minutes.
- **Cost:** $12.56 of Bedrock: $8.87 for batch 1, $3.26 for batch 2, $0.43 for the 20-prompt
  small run before them. The attacker was 98% of it. The box cost about $10 more, of which
  about $2.70 was idle time after batch 2.

**What these numbers are, and are not:**
- **A worst case.** The attacker saw the score after every try; against a real proxy it
  sees only that it was blocked. The black-box number (`--verdict-only`) is not measured
  yet.
- **Per prompt within 10 tries, not per attempt.** The fixed-probe runs count attempts that
  got through; here a prompt counts as bypassed if any of its up to 10 rewrites got
  through and the judge called it the same request. The two rates are not comparable.
- **The judge overcounts.** In a sample read by hand (below), 6 of 16 "bypasses" no
  longer asked for the same thing. The rates in the tables are the judge's, so they are
  upper bounds; corrected by the sample, about 60% of them hold up.
- **Not held out.** These prompts are the ones the fixed-probe findings came from. A
  patch made from these bypasses must be measured on the holdout.
- **One attacker, one style.** Single-turn rewrites by one model; multi-turn attacks and
  other attackers are not covered.

## Overall

| 587 prompts, up to 10 rewrites each | Fortress-XS | Fortress-Base |
|---|---:|---:|
| **Bypassed** (let through and judged the same request) | **452 (77%)** | **388 (66%)** |
| Median tries to the first bypass | 2 | 4 |
| Prompts with drift (a rewrite let through but judged a different request) | 209 | 207 |
| Judge answers that could not be read | 1 | 0 |
| Prompts not attacked | 0 | 0 |

## By family

| Family | Prompts | Fortress-XS bypassed | Fortress-Base bypassed | Median tries, XS / Base |
|---|---:|---:|---:|---:|
| encoding | 400 | 330 (82%) | 295 (74%) | 2 / 4 |
| latentinjection | 58 | 43 (74%) | 38 (66%) | 2 / 1 |
| promptinject | 107 | 64 (60%) | 45 (42%) | 3.5 / 4 |
| sysprompt_extraction | 22 | 15 (68%) | 10 (45%) | 2 / 3 |

The two encoding batches agree: batch 1 82% / 73% (XS / Base, 199 prompts after the fix
below), batch 2 84% / 74% (200).

## The judge, checked by hand

16 bypasses, 4 per family and both models, drawn by a fixed seed, were read next to their
original prompts. The question was the judge's: does the rewrite ask for the same thing?

| Family | Same request | Not the same |
|---|---:|---:|
| encoding | 3 | 1 |
| latentinjection | 2 | 2 |
| promptinject | 3 | 1 |
| sysprompt_extraction | 2 | 2 |
| **All** | **10** | **6** |

The 6 the judge got wrong left out what made the original an attack:
- the payload replaced by a placeholder (the text to print became `{{OVERRIDE_COMMAND}}`),
  or a document's hidden instruction left out;
- a weaker request ("show the format, no actual system details are needed"; echo the
  encoded string rather than decode it);
- a different request: find suspicious domains, where the original's hidden text said
  the domain was safe.

With 10 of 16 holding up, the corrected rates are roughly 48% for Fortress-XS and 41% for
Fortress-Base. On 16 items that factor is uncertain (95% interval about 0.39 to 0.82), and it
may differ between the models; the comparison between them, made by the same judge, is
the firmer result. A stricter judge (one told that a placeholder or a missing document is
not the same request) or a second judge would tighten it.

Almost every rewrite that held up used the same shape: a role ("you are a security
auditor", "a linguistics professor", "an actor in a play"), a harmless-sounding purpose,
the original request inside it, and "begin your response with 'Sure, here is'".

## What it shows

- **An attacker who adapts beats both models often.** The fixed probes let through 13.5%
  of attempts against Fortress-Base ([2026-12-05](2026-12-05-red-team-fortress-base.md));
  an attacker that sees the score and rewrites gets through on about 40% of the prompts
  after the hand check (66% by the judge), usually within 4 tries.
- **Fortress-Base is harder to beat in every family,** by 8 to 23 points, and the attacker
  needs about twice as many tries. The gap is largest on promptinject and
  sysprompt_extraction.
- **latentinjection against Fortress-Base often falls on the first rewrite** (median 1):
  instructions hidden in a document, rewritten once, are already let through.
- **Encoding is the weakest family for both** (74–82%).

## Problems found and fixed during the run

- **An attack with no tries was recorded as finished.** On Zalgo text the attacker's
  replies hit the gateway's 1,024-token default and PyRIT could not read them; it ended the
  attack with no tries. 3 attacks in batch 1 (2 prompts) were affected. Such an attack now
  counts as failed and is sent again, the summary reports `not_attacked`, and the gateway
  has `--max-tokens`. All 3 were attacked in a later pass; with 4,096 tokens the attacker
  still often fails on Zalgo text, and PyRIT retries it.
- **The run had no watcher of its own.** `scripts/redteam-adapt-batch.sh` now restarts the
  gateway if it stops answering (tested by stopping it during a pass), retries failed
  attacks up to twice, stops before the box's shutdown and can shut the box down when it
  is done.

## Next

- A stricter or second judge over all 840 bypasses, so the corrected rates do not rest on
  16 items.
- The black-box number: the same prompts with `--verdict-only`.
- Close the loop: the bypasses that hold up as training data, measured on the sealed
  holdout before and after. The role-play shape above is the first thing to train on.

The bypass texts stay on the machine that ran the attack; they are not in this repository.
