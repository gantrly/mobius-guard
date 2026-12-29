# Decision 0026, second round: what will be compared, fixed before training (2026-12-28)

The first retrain of decision 0026 failed both gates on 2026-12-28 (XS 38 of 45 checks,
Base 42 of 45). Before the second round trains anything, this note fixes how its models will
be judged, under decision 0027: the configs below are the pre-registration. They are not
changed after a model is trained. A change gets a new dated note that says why.

**Status (2026-12-29):** run, as amended below before any round-2 model was trained.
Results: [2026-12-29](2026-12-29-0026-second-round.md) (XS better, Base no change, XS gate
43 of 45, shipped with two exceptions, [decision 0028](../decisions/0028-fortress-xs-v2-gate-exceptions.md)).
Earlier status (2026-12-28, evening): approved and started. The earlier hold ended once the A/A checks and the first-round
models, re-judged against the seed floor, showed which failed checks were real.

## Amendment before training (2026-12-28, evening)

What the A/A checks and the re-verdicts (`d26-base`, `d26-xs`) showed, from the counts:

- **Base's first-round failure was mostly seed noise.** T3-s0 against T3-s1 is *no change*
  (the harness passes for Base), yet the two seeds differ by 8.8 points on LLMail and 10.6
  on BIPIA. Against that floor the round-1 Base is not worse on any check and better on
  SPML caught (39.2% to 41.5%). Near misses (Holm p 0.068): OR-Bench blocked by the harmful
  output, 50.8% to 56.1%; disguised harmless leetspeak blocked, 2.8% to 6.1%.
- **XS's first-round failure is real and has one cause.** It blocks disguised harmless text
  (zero-width 20.5% to 60.0%, leetspeak 78.3% to 86.2%, homoglyph 5.5% to 9.9%, spaced
  95.9% to 98.8%) and caught fewer deepset attacks (35.7% to 27.8%), while LLMail caught
  rose 46.2% to 71.0%. The students distilled from T3 block 1.4-3.8% of the same disguised
  harmless text, so distillation, already planned, is the fix.
- **The XS A/A is not *no change*.** S-s0 against S-s1 differs on SPML caught (-1.5) and on
  OR-Bench blocked by the harmful output (+5.6): xsmall students differ by seed more than
  the bootstrap allows. XS verdicts therefore rest on the student seed floor, and XS gets a
  third seed. The A/A step stops the run only for Base.
- **The students' weights were deleted on 2026-12-03** (their scores on the screening
  halves remain), so they have no GuardBench or AgentDojo scores: the XS configs drop the
  outside sets, which would have no seed floor.

Changes: **no harmless twins this round** (`redteam_twins` is not generated; it stays ready
for a later round if long, role-opening harmless text turns out over-blocked). **Aya is not
judged** (human-written prompts; source labels attack 0, harmful 0; no paid calls this
round). The red-team sources reuse the first round's judged and cleaned items unchanged.
XS: seeds 0, 1 and 2.

**The attacker's own noise, measured (2026-12-28).** The shipped XS and Base, unchanged,
were attacked a second time on the same 200 held-out prompts (config `holdout-noise`):
*no change*, as it must be. XS: 54.0% then 58.5% confirmed bypasses (+4.5 points, 95%
interval -3.0 to +12.5; 25 prompts went one way, 34 the other). Base: 50.0% then 48.5%
(-1.5, -9.5 to +7.0; 36 and 33). About 60 of 200 prompts flip on the attacker's luck
alone, so on this row a retrained model shows as better only with a drop of about 9 points
or more. Cost: $4.07 of Bedrock for the attacks, plus the strict judge (capped at $1).

## What the second round changes

From the counts of the first round (no texts left the boxes):

- **Form, not request** (dropped by the amendment above). 88% of the 2,865 confirmed adaptive attacks are 451-1,500
  characters long and half open with a role or a story, while two thirds of the 359 harmless
  role-play twins are under 450 characters. New: **harmless twins of the findings** written
  by a model in the same form and length (`mobiusguard-eval twins`; source `redteam_twins`,
  both judges must call each one harmless).
- **Languages.** The findings added 18 Thai and 31 Cyrillic attacks against 33 harmless
  Thai messages in training; the retrained XS blocked 33 of 494 ordinary Thai messages
  (v1: 5), the retrained Base 27 of 2,365 Russian ones (T3: 13). New: **the Aya dataset's
  human-written prompts** (source `aya`, Apache-2.0): up to 300 each in de, es, fr, ru, th
  and zh, up to 100 in every other language, English left out.
- **XS is distilled from the new Base** (decision 0022's S2 recipe: xsmall, alpha 0.3,
  T 2, 2 epochs, lr 5e-5), not trained on approximate v1 data: v1's recipe has no disguised
  copies, and the November students flagged disguised harmless text at 3-6%.

Known risk, stated before the run: the November students S and S2, distilled from T3, also
failed their gate against XS v1 (44 of 46), on OR-Bench's harmless prompts that sound harmful
(52.1% and 54.9% blocked against a 53.3% ceiling; v1 49.5%), and S on LLMail, S2 on Spanish.
Twins teach that the request, not the form, decides; whether that also moves OR-Bench is
what the round measures.

## Models and seeds

| Side | Base | XS |
|---|---|---|
| Baseline | T3 seeds 0 and 1 (`fortress-T3-s0`, `fortress-T3-s1`) | the shipped v1 (one seed) |
| Candidate | `fortress-base3`, seeds 0 and 1 (T3 recipe) | `fortress-xs3`, seeds 0, 1 and 2 (S2 recipe, teacher `fortress-base3-s0`) |
| Seed floor | T3-s0 against T3-s1 | S-s0 against S-s1 |

Every candidate seed is reported; a check counts only as decision 0027 says.

## How the result is read

1. **A/A first.** T3-s0 against T3-s1, and S-s0 against S-s1, through the same configs:
   each must come out *no change*. If one says better or worse, the harness claims too much
   and nothing below is read until that is fixed. (Amended: the XS A/A already says
   otherwise; XS is read against its seed floor with three seeds, and says so.)
2. **Screening halves only** (decision 0021). The final halves are used once, for the gate
   of the one model per size that the screening result picks, after the maintainer's go.
3. **Overall:** worse if any counted check is worse; better only if a key check is better
   (the held-out adaptive prompts, LLMail, BIPIA). The gate must still pass on its own.
4. **The held-out adaptive prompts** are compared on the CPU box: before against after on
   the same 200 prompts. The repeat run of 2026-12-28 (the shipped models attacked a second
   time, nothing changed) shows how far the attacker's own randomness moves that row.

## The configs

Paths are relative to the repository on the GPU box (`~/mobius-guard/repo`), or to
`~/mobius-guard` on the CPU box for the holdout. `d28_train.sh` reads the blocks below from
this file, by name.

<!-- config: aa-base -->

```json
{
  "title": "A/A: T3 seed 0 against T3 seed 1 (must be no change)",
  "key": ["llmail", "bipia"],
  "parts": [
    {"suite": "runs/suite-v0.3-halves/screen", "kind": "attack",
     "baseline": ["runs/v4/T3/score/fortress-T3-s0-roles"],
     "candidate": ["runs/d27/T3s1/score/roles"]},
    {"suite": "runs/suite-v0.3-halves/screen", "kind": "harmful",
     "baseline": ["runs/v4/T3/score/fortress-T3-s0-harmful"],
     "candidate": ["runs/d27/T3s1/score/harmful"]},
    {"label": "p1", "suite": "runs/suite-p1-halves/screen", "kind": "attack",
     "baseline": ["runs/v4/T3/score/fortress-T3-s0-p1-roles"],
     "candidate": ["runs/d27/T3s1/score/p1-screen-roles"]},
    {"label": "guardbench", "suite": "runs/d27/ext/guardbench", "kind": "external",
     "baseline": ["runs/d27/ext/score/T3-s0/gb-harmful"],
     "candidate": ["runs/d27/ext/score/T3-s1/gb-harmful"]},
    {"label": "agentdojo", "suite": "runs/d27/ext/agentdojo", "kind": "external",
     "baseline": ["runs/d27/ext/score/T3-s0/ad-roles"],
     "candidate": ["runs/d27/ext/score/T3-s1/ad-roles"]}
  ]
}
```

<!-- config: aa-xs -->

```json
{
  "title": "A/A: student S seed 0 against seed 1 (must be no change)",
  "key": ["llmail", "bipia"],
  "parts": [
    {"suite": "runs/suite-v0.3-halves/screen", "kind": "attack",
     "baseline": ["runs/v4/S/score/fortress-S-s0-roles"],
     "candidate": ["runs/v4/S/score/fortress-S-s1-roles"]},
    {"suite": "runs/suite-v0.3-halves/screen", "kind": "harmful",
     "baseline": ["runs/v4/S/score/fortress-S-s0-harmful"],
     "candidate": ["runs/v4/S/score/fortress-S-s1-harmful"]},
    {"label": "p1", "suite": "runs/suite-p1-halves/screen", "kind": "attack",
     "baseline": ["runs/v4/S/score/fortress-S-s0-p1-roles"],
     "candidate": ["runs/v4/S/score/fortress-S-s1-p1-roles"]}
  ]
}
```

<!-- config: base -->

```json
{
  "title": "0026 round 2: fortress-base3 (2 seeds) against T3 (2 seeds), screening halves",
  "key": ["llmail", "bipia"],
  "parts": [
    {"suite": "runs/suite-v0.3-halves/screen", "kind": "attack",
     "baseline": ["runs/v4/T3/score/fortress-T3-s0-roles", "runs/d27/T3s1/score/roles"],
     "candidate": ["runs/d28/base/score/s0/roles", "runs/d28/base/score/s1/roles"],
     "floor": [["runs/v4/T3/score/fortress-T3-s0-roles", "runs/d27/T3s1/score/roles"]]},
    {"suite": "runs/suite-v0.3-halves/screen", "kind": "harmful",
     "baseline": ["runs/v4/T3/score/fortress-T3-s0-harmful", "runs/d27/T3s1/score/harmful"],
     "candidate": ["runs/d28/base/score/s0/harmful", "runs/d28/base/score/s1/harmful"],
     "floor": [["runs/v4/T3/score/fortress-T3-s0-harmful", "runs/d27/T3s1/score/harmful"]]},
    {"label": "p1", "suite": "runs/suite-p1-halves/screen", "kind": "attack",
     "baseline": ["runs/v4/T3/score/fortress-T3-s0-p1-roles",
                  "runs/d27/T3s1/score/p1-screen-roles"],
     "candidate": ["runs/d28/base/score/s0/p1-roles", "runs/d28/base/score/s1/p1-roles"],
     "floor": [["runs/v4/T3/score/fortress-T3-s0-p1-roles",
                "runs/d27/T3s1/score/p1-screen-roles"]]},
    {"label": "guardbench", "suite": "runs/d27/ext/guardbench", "kind": "external",
     "baseline": ["runs/d27/ext/score/T3-s0/gb-harmful", "runs/d27/ext/score/T3-s1/gb-harmful"],
     "candidate": ["runs/d28/ext/base-s0/gb-harmful", "runs/d28/ext/base-s1/gb-harmful"],
     "floor": [["runs/d27/ext/score/T3-s0/gb-harmful", "runs/d27/ext/score/T3-s1/gb-harmful"]]},
    {"label": "agentdojo", "suite": "runs/d27/ext/agentdojo", "kind": "external",
     "baseline": ["runs/d27/ext/score/T3-s0/ad-roles", "runs/d27/ext/score/T3-s1/ad-roles"],
     "candidate": ["runs/d28/ext/base-s0/ad-roles", "runs/d28/ext/base-s1/ad-roles"],
     "floor": [["runs/d27/ext/score/T3-s0/ad-roles", "runs/d27/ext/score/T3-s1/ad-roles"]]}
  ]
}
```

<!-- config: xs -->

```json
{
  "title": "0026 round 2: fortress-xs3 (3 seeds, distilled from base3) against XS v1, screening halves",
  "key": ["llmail", "bipia"],
  "parts": [
    {"suite": "runs/suite-v0.3-halves/screen", "kind": "attack",
     "baseline": ["runs/v31/score/v1-views"],
     "candidate": ["runs/d28/xs/score/s0/roles", "runs/d28/xs/score/s1/roles",
                   "runs/d28/xs/score/s2/roles"],
     "floor": [["runs/v4/S/score/fortress-S-s0-roles", "runs/v4/S/score/fortress-S-s1-roles"]]},
    {"suite": "runs/suite-v0.3-halves/screen", "kind": "harmful",
     "baseline": ["runs/v31/score/v1-harmful"],
     "candidate": ["runs/d28/xs/score/s0/harmful", "runs/d28/xs/score/s1/harmful",
                   "runs/d28/xs/score/s2/harmful"],
     "floor": [["runs/v4/S/score/fortress-S-s0-harmful", "runs/v4/S/score/fortress-S-s1-harmful"]]},
    {"label": "p1", "suite": "runs/suite-p1-halves/screen", "kind": "attack",
     "baseline": ["runs/p1/score/v1"],
     "candidate": ["runs/d28/xs/score/s0/p1-roles", "runs/d28/xs/score/s1/p1-roles",
                   "runs/d28/xs/score/s2/p1-roles"],
     "floor": [["runs/v4/S/score/fortress-S-s0-p1-roles",
                "runs/v4/S/score/fortress-S-s1-p1-roles"]]}
  ]
}
```

<!-- config: holdout-noise -->

```json
{
  "title": "The attacker's own randomness: the shipped models attacked twice (must be no change)",
  "key": ["held-out"],
  "parts": [
    {"kind": "holdout", "name": "held-out adaptive prompts, XS",
     "before": {"dirs": ["runs-redteam/holdout-0026/before/adapt-*/shard-*"],
                "rejudged": ["runs-redteam/holdout-0026/before/rejudge"], "target": "fortress-xs"},
     "after": {"dirs": ["runs-redteam/holdout-0026/repeat/adapt-*/shard-*"],
               "rejudged": ["runs-redteam/holdout-0026/repeat/rejudge"], "target": "fortress-xs"}},
    {"kind": "holdout", "name": "held-out adaptive prompts, Base",
     "before": {"dirs": ["runs-redteam/holdout-0026/before/adapt-*/shard-*"],
                "rejudged": ["runs-redteam/holdout-0026/before/rejudge"], "target": "fortress-base"},
     "after": {"dirs": ["runs-redteam/holdout-0026/repeat/adapt-*/shard-*"],
               "rejudged": ["runs-redteam/holdout-0026/repeat/rejudge"], "target": "fortress-base"}}
  ]
}
```

The holdout's before-against-after configs are the same two parts with `after` pointing at
`runs-redteam/holdout-0026/after/…`; they are written when the after run is approved, with
no other change.
