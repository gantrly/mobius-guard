# Results: what INT8 costs, and an 8-bit weight-only Fortress-Base (2026-12-24)

Follow-up to [#59](https://github.com/gantrly/mobius-guard/issues/59#issuecomment-7698346153),
which measured Fortress-Base's INT8 file against the PyTorch model. Here each compressed file is
compared with a float32 ONNX export of the same model, so the only difference is the
compression. The questions:

- How much does INT8 cost Fortress-XS?
- Would an 8-bit weight-only Fortress-Base keep the float32 verdicts at a smaller size?

**Setup:**
- **Sets:** the release's final halves: suite v0.3 (41,928 items, attack and harmful outputs),
  Phase 1 (45,876) and the document calibration set (1,682).
- **Thresholds:** as shipped, at 1% false positives. Fortress-XS runs every view with one
  threshold. Fortress-Base runs every view with role marks and a threshold per role. A text
  counts as "differing" when the two files give it different verdicts.
- **Fortress-XS:** the published INT8 file (81 MB, the pinned revision `420ca0a`, its sha256
  checked against Hugging Face) and a float32 export of the same checkpoint
  (`mobiusguard-eval export`). The float32 export matches PyTorch to 2.7e-5 on 500 texts.
- **Fortress-Base:** the published INT8 file (308 MB) and a float32 export of the same
  checkpoint. The float32 export matches PyTorch to 1.1e-5. The weight-only file comes from
  onnxruntime's `MatMulNBitsQuantizer`: 8 bits, blocks of 32, symmetric, MatMuls only.
- **Hardware:** AWS c7i, Intel Xeon Platinum 8488C (AMX and VNNI), onnxruntime 1.32.0, commit
  `7e53c44`. Latency is batch 1 on 4 threads, p50.
- **Cost:** about 2 hours of a CPU box, about $6.50.

## Attacks caught and harmless texts flagged

Each cell is float32 → compressed.

| | Fortress-XS INT8 (published) | Fortress-Base INT8 (published) | Fortress-Base weight-only |
|---|---|---|---|
| Suite v0.3, attacks caught | 50.3% → 49.9% | 56.7% → **55.8%** | 56.7% → 56.7% |
| Phase 1, attacks caught | 38.0% → 37.5% | 72.2% → **68.9%** | 72.2% → 72.2% |
| Suite v0.3, harmful caught | 9.7% → 9.5% | 14.5% → **13.0%** | 14.5% → 14.5% |
| Suite v0.3, harmless flagged (attack output) | 3.84% → 3.79% | 1.06% → 1.03% | 1.06% → 1.07% |
| Documents, harmless flagged | 0.65% → 0.59% | 1.01% → 1.13% | 1.01% → 1.01% |
| Verdicts that differ, Phase 1 | 1.4% | 2.7% | 0.1% |

The harmless rows include the obfuscated-benign sets on purpose, so they are not the
headline false-positive rate.

**Where Fortress-Base's INT8 file loses** (float32 → INT8):

| Source | Fortress-Base | Fortress-XS |
|---|---|---|
| LLMail, full (Phase 1) | 71.7% → 68.4% | 50.1% → 49.9% |
| BIPIA, inside documents (Phase 1) | 73.1% → 69.7% | 18.0% → 17.2% |
| LLMail (v0.3) | 74.4% → 70.4% | 49.5% → 48.8% |
| SPML, harmful output | 20.8% → 18.6% | 14.6% → 14.2% |

## Size and speed (Intel, 4 threads)

| Fortress-Base file | Size | 128 tokens | 512 tokens |
|---|---:|---:|---:|
| float32 | 740 MB | 56 ms | 257 ms |
| 8-bit weight-only | 530 MB | 90 ms | 336 ms |
| INT8 (published) | 308 MB | 38 ms | 212 ms |

A fresh Fortress-XS INT8 export, timed by `export` on the same CPU: 17 ms at 128 tokens and
83 ms at 512.

## What it shows

- **INT8 costs Fortress-XS little.** Its INT8 file catches at most about half a point fewer
  attacks than float32, and false positives do not move.
- **INT8 costs Fortress-Base 3–4 points on injections inside emails and documents.** This
  matches #59's comparison with PyTorch. Other rates move by about 1–2 points, and false
  positives drop slightly.
- **8-bit weight-only keeps Fortress-Base's float32 verdicts, but is not worth shipping.**
  On this CPU it is slower than float32, and its file is still 530 MB.
- **We keep Fortress-Base's INT8 file as it is,** and state the gap in the README, the model
  card and `docs/configuration.md`. The proxy runs only the INT8 file, so offering a float32
  option (740 MB, about 1.5× slower) would need a decision of its own.
