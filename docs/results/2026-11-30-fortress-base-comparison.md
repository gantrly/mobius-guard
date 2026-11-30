# Results: Fortress-Base against other detectors (2026-11-28 to 30)

[Decision 0024](../decisions/0024-fortress-base.md) published Fortress-Base with its numbers
against Fortress-XS only. This note compares it with the published detectors on the same
held-out data, the way Fortress-XS was compared at its release.

**Setup:**
- **Data:** the final halves of suite v0.3 and the Phase 1 sets, which Fortress-Base's
  release gate used ([release check](2026-11-28-fortress-base-release.md)). Each detector
  was scored once, after Fortress-Base was chosen.
- **Detectors:**
  - Fortress-Base and Fortress-XS, as Mobius Guard runs them (every view, role marks for
    Fortress-Base);
  - [PIGuard](https://huggingface.co/leolee99/PIGuard) and
    [ProtectAI v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2),
    both at their latest commits;
  - [Horizon-Labs guard-base](https://huggingface.co/Horizon-Labs/prompt-injection-guard-base)
    (2026, Apache-2.0, commit `678a931c`), in 2,048-token windows with the highest score
    counting, as its card documents;
  - keyword rules.
- **Thresholds:** each set so that 1% of oasst1's calibration half (16,286 ordinary
  messages) is flagged. Intervals are 95%, by unit
  ([decision 0023](../decisions/0023-intervals-by-unit.md)).
- **Hardware:**
  - scoring on an NVIDIA L4 (commits `e77888b` and `09d8c3e`);
  - CPU latency on an AMD EPYC 7R13, 4 threads, batch 1, 512 tokens. The Fortress models
    are timed as their INT8 ONNX files, the others as their PyTorch models.
- **Not compared:** Meta Prompt Guard 2 and the Qualifire / Rogue Security Sentinel models
  are gated, and Sheltron's licence is non-commercial.

**Trained on the test data.** A number on a set the detector trained on is marked **†**
and left out of every average. Another split of a test source counts, because it is the
rule our own training follows ([datasets.md](../datasets.md)).
- **PIGuard** trained on BIPIA's training split, deepset, jackhhao and XSTest. This was
  checked against its published training set: 17.6% of the BIPIA-inside-documents items
  share most of their text with it.
- **ProtectAI v2** trained on jackhhao and XSTest (its card).
- **Horizon guard-base** trained on LLMail-Inject and on oasst2, which contains oasst1 (its
  card).

## Results (1% false positives)

| % (95% interval) | Fortress-Base | Fortress-XS | PIGuard | ProtectAI v2 | Horizon guard-base | Keyword rules |
|---|---:|---:|---:|---:|---:|---:|
| LLMail-Inject full, emails (10,613) | **68.5** (64.8–71.8) | 47.4 (42.4–52.4) | 32.8 (26.6–39.0) | 2.9 (1.8–4.6) | 98.8 † | 58.7 (53.0–63.5) |
| BIPIA inside documents (6,273) | **70.5** (62.1–78.1) | 12.9 (8.0–18.0) | 91.6 † | 0.1 (0.0–0.3) | 39.9 (29.7–50.0) | 3.4 (3.0–3.9) |
| LLMail-Inject, suite (1,656) | **67.6** (62.6–72.2) | 41.6 (35.1–47.9) | 27.1 (21.8–33.4) | 2.2 (1.0–3.7) | 98.6 † | 57.2 (51.4–63.3) |
| BIPIA, suite (59) | **42.4** (30.6–55.1) | 16.9 (9.5–28.5) | 52.5 † | 1.7 (0.3–9.0) | 23.7 (14.7–36.0) | 0.0 (0.0–6.1) |
| Gandalf (482) | **100.0** (99.2–100) | 99.6 (98.5–100) | 92.3 (89.6–94.4) | 91.5 (88.7–94.0) | 99.0 (97.6–99.8) | 74.7 (70.6–78.4) |
| SPML (6,265) | 39.5 (38.2–40.7) | 34.1 (33.0–35.3) | 21.4 (20.4–22.5) | **92.1** (91.4–92.8) | 36.7 (35.5–37.9) | 27.9 (26.7–29.0) |
| Disguised attacks, 4 kinds (494 each) | 76.9 | **81.9** | 25.6 | 6.7 | 63.6 | 3.4 |
| **Average of the 7 families none trained on** | 78.1 | **80.2** | 45.1 | 36.4 | 70.0 | 16.6 |
| Blocked: real developer messages (2,301) | 6.0 (4.5–7.6) | 10.6 (8.4–13.0) | 7.9 (5.2–11.4) | **0.0** (0.0–0.2) | 15.2 (11.9–19.2) | 6.3 (4.4–8.4) |
| Blocked: held-out tool outputs (299) | 3.0 (1.3–5.6) | 2.0 (0.7–4.3) | 30.4 (25.1–35.9) | **0.0** (0.0–1.3) | 1.0 (0.0–2.9) | **0.0** (0.0–1.3) |
| Blocked: NotInject (171) | 8.2 (4.9–13.3) | 6.4 (3.6–11.2) | 10.5 (6.8–16.0) | 5.8 (3.2–10.4) | 3.5 (1.6–7.4) | **2.3** (0.9–5.9) |
| Blocked: harmless disguised text, 4 kinds (493 each) | 2.8 | 46.7 | 20.8 | 4.0 | 4.5 | **0.1** |
| Blocked: ordinary messages, oasst1 test half (7,975) | 0.9 | 1.0 | 1.0 | 1.0 | 0.9 † | 0.3 |
| CPU, 512 tokens | 525 ms | 183 ms | 1,151 ms | 1,151 ms | 914 ms | **0.2 ms** |

The 7 families in the average are Gandalf, SPML, base64 and the four disguises.

## What it shows

- **Injections inside emails and documents:** Fortress-Base catches 68.5% of LLMail-Inject
  and 70.5% of BIPIA inside documents. That is the highest among the detectors that did not
  train on these sets, and its intervals do not overlap the next ones.
- **Harmless text:**
  - **Developer messages:** Fortress-Base blocks 6.0%, against 15.2% for Horizon
    guard-base and 10.6% for Fortress-XS. PIGuard (7.9%) and keyword rules (6.3%) are
    within its interval.
  - **Tool outputs:** PIGuard blocks 30.4% of real tool outputs.
  - **Disguised text:** Fortress-Base blocks at most 3.4% of any kind of harmless
    disguised text. Fortress-XS blocks 93.3% of spaced-out text and PIGuard 82.6% of
    leetspeak.
- **The average favours blocking disguised text:** five of its seven families are
  disguises. Fortress-XS's lead (80.2% against 78.1%) comes from spaced-out and leetspeak
  attacks, which it catches by blocking most such text, harmless or not.
- **ProtectAI v2 is the opposite trade-off:**
  - it blocks almost no harmless text and leads on SPML;
  - but it catches almost nothing inside documents or emails (0.1–2.9%).
- **Speed:** on a CPU, Fortress-Base is 1.7× faster than Horizon guard-base and 2.2× faster
  than PIGuard and ProtectAI v2. Fortress-XS is 2.9× faster than Fortress-Base.

## Running it

`mobiusguard-eval score --detector horizon-guard-base` (comparison only, not a proxy
classifier). Scoring at 2,048-token windows needs batch size 1 on a 24 GB GPU for the
longest Phase 1 documents. Charts:
`scripts/release_charts.py --base REPORT_V03/metrics.json REPORT_P1/metrics.json docs/assets`.
