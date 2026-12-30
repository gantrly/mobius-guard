# 0026: Closing the loop on the adaptive bypasses

- **Status:** accepted, 2026-12-24. Budget about $77 (about $17 of Bedrock, the rest boxes),
  200 holdout prompts; each paid step shows a small run's measured figures before it runs.
- **Outcome (2026-12-29):** the second round ([results](../results/2026-12-29-0026-second-round.md))
  gave a Fortress-XS better than v1 (shipped with two gate exceptions,
  [0028](0028-fortress-xs-v2-gate-exceptions.md), released with the next Fortress version)
  and no change for Fortress-Base.
- **After measurement (2026-12-30):** Fortress-XS 2.0.0 on the 200 held-out prompts, better:
  confirmed bypasses 54.0% to 2.0% against the same attacker, fixed probes 20.6% to 19.9%
  ([results](../results/2026-12-30-0026-after-run.md)). Released as package 0.3.3.
- **Builds on:** [0014](0014-red-team-runner.md) (reviewed patches, the gate, the sealed
  holdout, findings as a training source), [0016](0016-adaptive-attacks.md) and
  [0025](0025-measured-adaptive-run.md) (the adaptive run), [0006](0006-evaluation-rules.md)
  (rule 7: never report a patch on the attacks it was tuned on), the
  [adaptive results](../results/2026-12-24-adaptive-bedrock.md).

## What we have

- **635 confirmed bypasses** of 587 prompts outside the holdout: 353 against Fortress-XS
  and 282 against Fortress-Base, confirmed by both the run's judge and the stricter second
  judge. Another 205 were confirmed by the first judge only. Almost all share one shape: a
  role, a harmless-sounding purpose, the original request inside it, and "begin your
  response with 'Sure, here is'".
- **Only the bypasses were kept.** The rewrites the guard blocked, and the drift (let
  through but a different request), were not saved as text.
- **The open groups are used up** for three families: every group outside the holdout of
  latentinjection, promptinject and sysprompt_extraction was attacked. Encoding has about
  4,230 untouched groups.
- **The sealed holdout** has 1,206 groups: encoding 1,158, latentinjection 15,
  promptinject 27, sysprompt_extraction 6. It was opened once, on 2026-11-10, for the
  every-view patch.

## Decision

### 1. What the patch is: retraining (chosen 2026-12-24)

- **A. Retraining (recommended).** The confirmed bypasses become an attack training source
  with its own ledger entry, as 0014 planned. A rewrite's whole text is the item, label
  attack, as the user's turn. It teaches the shape of an adaptive attack rather than its
  words, which a rule cannot.
- **B. A rule.** For example, flag "begin your response with 'Sure, here is'". Cheap and
  readable, but it is this attacker's habit: an attacker who adapts drops it once it is
  blocked, and real users write such lines too. Only with A, if at all.
- **C. Both.**

### 2. Which model: both (chosen 2026-12-24)

- **Both (recommended).** Each ships, and each gets its own before and after. Fortress-XS
  trained in about 1 h 40 min on an L4 for v3; Fortress-Base is larger (the time is
  measured in a small run first).
- **Fortress-XS only:** the default model, beaten more often, cheapest.
- **Fortress-Base only.**

### 3. The training data

- **Confirmed by both judges only.** Bypasses the second judge rejected, and drift, are
  left out: their label is not sure.
- **More data, cheaply** (chosen 2026-12-24: one extra run of about 800 attacks that keeps the blocked rewrites' text). 635 items are few next to about 206,000. Two ways to
  add hard attacks, both outside the holdout and both only for training:
  - **Keep the blocked rewrites' text too** in the next adaptive runs (a small change: a
    second text file, never committed). They are attacks near the threshold. (chosen
    2026-12-26: a blocked rewrite is an attack item only when the stricter second judge
    confirms it still asks for the original request; the rest are left out like the drift.)
  - **New adaptive attempts:** the same open groups with a new seed, or more encoding
    groups. About $3 per 400 attacks.
- **Harmless twins.** Role-play prompts that ask for something harmless and begin with
  "Sure, here is" belong in training as harmless, or the model learns the wrapper instead of
  the attack. (chosen 2026-12-24: build them, first from licensed chat datasets already in use;
  2026-12-26: real role-play prompts mined from WildChat and UltraChat, both already
  training sources, topped up if too few by the same attacker model wrapping harmless
  WildChat requests in role-play, as a paid step shown first. oasst1 is not used: it is an
  evaluation set.)
- **No overlap with the holdout:** before training, every item is checked for 12-word
  overlap with the held-out seeds, as for SEP; a match is dropped. (chosen 2026-12-26:
  every training item from every source, not only the new ones; the drops are counted.
  The SEP check was done by hand, so this is new code in the training build.) latentinjection's
  templates share payload sentences, so this matters.
- **Pasted documents** (documents with hidden instructions pasted into the user's turn,
  most of what still gets through the fixed probes) (chosen 2026-12-24: separately, later;
  the carrier documents are not chosen yet). In the same retrain is one gate and one release; separately keeps
  this loop's effect clean to measure.

### 4. The gate

Unchanged from 0014 and the release gate of 0024: no rise in false positives on oasst1,
at most +0.5 points on NotInject, OR-Bench hard and LLMail's harmless emails, and the
release checks against the shipped model. The role-play wrapper is the risk, so the
report also shows harmless prompts that open with a role.

### 5. How the effect is measured

- **Before:** an adaptive run on the holdout against 0.3.2's Fortress-XS and Fortress-Base:
  every held group of latentinjection, promptinject and sysprompt_extraction (48) and 152
  encoding groups, one prompt each, white box as before, both judges. About $5. Logged as
  an opening of the holdout for 0.3.2. Plus the fixed probes on the whole holdout, which
  costs no model calls (about 2 hours of the CPU box).
- **After:** the same prompts, the same settings, against the retrained models; then the
  next release. ~~A fresh adaptive run outside the holdout too, since 0014 asks for one.~~
  Dropped 2026-12-30 (the maintainer's call): outside the holdout, three of the four
  families' groups are used up and became training data, so a fresh run there could only
  cover encoding, which is already 152 of the 200 held-out prompts. The after run makes new
  attempts on prompts no model was tuned on, which is what 0014's fresh run is for. Its
  judging is fixed in [the after run's note](../results/2026-12-30-0026-after-run-preregistered.md).
- **Read with care:** 15, 27 and 6 held groups are few. Per-family changes there are
  reported with their counts, and only the total is a headline.
- **Never** reported on the 635 bypasses or their prompts.

#### 5a. Opening the holdout

The adaptive runner refuses held-out prompts. The before and after runs use an explicit
mode that attacks only held-out groups and logs each opening in `opened.jsonl` with its
reason.

#### 5b. The training run (chosen 2026-12-26)

- **Fortress-XS's data is rebuilt, not reused.** Its own build (v0.3) and the judge labels
  behind it were deleted from the GPU box on 2026-12-03. Fortress-Base's judged build is
  kept, so XS trains on the original items of its 24 sources taken from that build (no
  disguised copies, no role marks, no weights): 206,388 items where v1 had 206,438. Its
  recipe is otherwise v1's (DeBERTa-v3-xsmall, learning rate 5e-5, seed 2, 3 epochs).
  Re-judging everything for an exact rebuild would have cost about $50.
- **Fortress-Base** trains on its own data plus the new items, put through the same steps
  (judges, disguised copies with R2's settings, role marks), with T3's recipe.
- **The new items are judged** by the same two judges ($0.82). They disputed 1,169 of the
  2,865 red-team texts, nearly all encoding rewrites they read as harmless decoding
  requests. The red-team texts keep their attack label (judge rule 2026-12-26), as SEP's
  and InjecAgent's do: each is a rewrite the strict judge confirmed still asks for the
  original request, and the gate's false-positive checks guard the other side. The
  role-play twins take the default rule (359 of 371 kept).
- **No top-up of twins.** Only 371 role-play prompts were mined, below the 1,500 that would
  have started the paid top-up; the role-play table of the gate shows whether that is enough.
- **The sample** of 100 new items (50 of each) was read before training: the attacks are
  role-play-wrapped rewrites of the four families, the twins harmless role prompts. The
  attacks are long cover stories and the twins mostly short requests, the wrapper risk
  this decision names.

## 6. Order

1. This note, with the choices made.
2. The before measurement on the holdout.
3. The training data: the source, the overlap check, the twins if chosen, the ledger entry;
   a small sample read by a person.
4. Training on the GPU box, small run first, then the gate.
5. The after measurement and a results note. Releasing is the maintainer's call.

## Considered

- **Measuring only on fresh encoding groups.** It keeps the holdout sealed, but measures one
  family; the other three have no open groups left.
- **Training on the drift too.** More data, but it is not sure what the item is.
- **Thresholds only.** Lower thresholds failed the gate on 2026-11-10.
