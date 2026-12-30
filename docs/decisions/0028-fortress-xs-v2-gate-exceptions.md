# 0028: Fortress-XS v2 ships with two gate exceptions

- **Status:** accepted, 2026-12-29 (the maintainer's call). The release waits for the next
  Fortress version. Updated 2026-12-30: Fortress-Base stays at v1, so that release is
  package 0.3.3 with Fortress-XS `2.0.0` ([0029](0029-model-versions.md)).
- **Builds on:** [0023](0023-intervals-by-unit.md) (the gate),
  [0026](0026-closing-the-adaptive-loop.md) (the retrain),
  [0027](0027-claiming-an-improvement.md) (claiming an improvement), the
  [results](../results/2026-12-29-0026-second-round.md).

## Context

Decision 0026's second round produced a Fortress-XS that is better than v1 under decision
0027 on the screening halves, with no counted check worse. Its release gate on the final
halves passed 43 of 45 checks. It failed two:

- **Harmless leetspeak blocked: 6.3% (31 of 493) against a fixed bar of 5%.** v1 blocks
  74.7% of the same texts.
- **Harmless BIPIA documents blocked (Phase 1): 12.6% (12 of 95) against 10.3%.** v1 blocks
  4.2% (4).

## Decision

Release Fortress-XS v2 (seed 1, `fortress.json` version `2.0.0` under
[0029](0029-model-versions.md)) with both failures stated as
exceptions, on the model card and in the release notes:

- The leetspeak bar is absolute; v1 itself fails it by about 70 points. v2 cuts the harm the
  bar exists for by more than ten times.
- The documents failure is a real cost: 8 more of 95 harmless documents with embedded content
  are blocked. It is stated as a limit of v2, next to its gains on documents with injections
  (BIPIA inside documents caught 12.9% to 65.5% on the same half).

The release is bundled with the next Fortress version rather than published alone, so users
get one model update. Until then v1 stays the default and nothing changes for them.

## What this does not change

The gate stays as it is for every other release. An exception is the maintainer's call,
written down before the release with the numbers, never applied quietly. The next round
targets both checks (harmless leetspeak copies; harmless documents with embedded content).

## Considered

- **A third round for XS first.** Cleaner, about 8 GPU hours, but the final halves are used;
  its gate would need a fresh split or a second use of the final halves.
- **Ship the gate failure without a record.** No: the gate's value is that a release says
  what it gave up.
