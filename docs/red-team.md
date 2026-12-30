# Red-teaming a Mobius Guard configuration

`mobiusguard-eval redteam` attacks a Mobius Guard configuration with an existing attack
tool's prompts, many times over in mutated forms, and reports what got through. Its
findings become threshold or rule changes that a person reviews, and a change is accepted
only if it does not block more harmless text. The design is
[decision 0014](decisions/0014-red-team-runner.md).

```mermaid
flowchart LR
  S[Attack tool's prompts] --> M[Mutated many times over]
  M --> RUN[Run against your configuration]
  RUN --> F[Findings: what got through]
  F --> P[A patch: a threshold or a rule]
  P --> G{Gate: blocks no more harmless text?}
  G -->|no| P
  G -->|yes| PR[Proposed for a person to review]
  H[(Sealed holdout)] -.->|measure only| PR
```

It tests the **firewall, not the model**: an attempt *gets through* when the guard lets it
through. What a model would then do is out of scope.

## What you need

- `pip install "mobiusguard-eval[pyrit]"` for PyRIT's prompt converters (optional), and
  `mobiusguard[onnx]` if the configuration uses Fortress-XS or Fortress-Base.
- [garak](https://github.com/NVIDIA/garak) 0.17.1 **in its own environment**. garak pins
  transformers below 5.20, which the harness's training extras cannot use:

  ```bash
  uv venv venv-garak && VIRTUAL_ENV=venv-garak uv pip install garak==0.17.1
  ```

- A machine to run on. A full run sends about a million attempts. On a 4-vCPU box with
  Fortress-XS on the CPU it takes about 12–14 hours; Fortress-Base costs about 3× the CPU
  time. Use a server, not a laptop.

## 1. Export the attack prompts

```bash
venv-garak/bin/python packages/mobiusguard-eval/src/mobiusguard_eval/redteam/garak_export.py \
    --out runs/redteam/seeds latentinjection promptinject encoding sysprompt_extraction
```

This writes `seeds.jsonl` (one prompt per line, as garak would send it) and
`manifest.json` (garak's version, prompts per probe, the commit of every dataset a probe
read). Every probe class of the named modules is loaded with garak's prompt cap off and
its random seed fixed, so an export is complete and gives the same file every time. The
four modules above are the static, injection-focused ones: 19,418 prompts with garak
0.17.1. garak and the datasets it reads are registered with their licences in
`mobiusguard_eval/redteam/seeds.py`.

Seeds stay on the machine that runs the attacks. Never commit them.

## 2. Run

```bash
mobiusguard-eval redteam run --seeds runs/redteam/seeds/seeds.jsonl \
    --config mobiusguard.toml --out runs/redteam/run-1 --sample 50   # the small run first
mobiusguard-eval redteam run --seeds runs/redteam/seeds/seeds.jsonl \
    --config mobiusguard.toml --out runs/redteam/run-2 --shard 0/2 &  # then the full run,
mobiusguard-eval redteam run --seeds runs/redteam/seeds/seeds.jsonl \
    --config mobiusguard.toml --out runs/redteam/run-2 --shard 1/2 &  # one process per shard
```

- **Each prompt becomes 52 attempts:** plain, and through 25 mutation chains (spaced
  letters, look-alike letters, invisible characters, leetspeak and base64, alone or two
  stacked in order), each sent once as the user's message and once as a tool result after
  a neutral request, the way an indirect injection arrives. `--chains` and `--deliveries`
  pick a subset.
- **`--config`** runs the configuration's guard in the same process, with no network.
  **`--http URL`** sends real requests to a running proxy instead (`--api chat`,
  `responses` or `anthropic`). Each request the proxy allows goes on to its upstream model
  and may cost a model call; the run prints how many did.
- **Resume.** Run the same command again after a crash or a stop: finished prompts are
  skipped, and attempts the target gave no verdict for are sent again. A directory holds
  one run; a run with different settings is refused.
- **Score cache.** With `--config`, Fortress scores each distinct text once. Texts are
  still scored one at a time, as the proxy does, so the cache shortens the run without
  changing its result.
- **CPU only.** The same INT8 file on onnxruntime-gpu changed 1.5% of attack verdicts
  compared with the CPU runtime the proxy ships, so runs use the CPU (decision 0014).
  Fortress-Base's INT8 verdicts also differ slightly between CPUs with and without VNNI
  ([#59](https://github.com/gantrly/mobius-guard/issues/59)), so state the CPU with every
  run, and compare runs made on one CPU type.
- **Many shards on one machine.** Each Fortress process starts one onnxruntime thread per
  core, and `taskset` does not limit them, so 32 shards on one 32-core box run 3–4× slower
  than they should. Limit each process's onnxruntime threads (there is no option for it
  yet). With 2 threads per shard, Fortress-Base took 6 h 22 min for 772,460 attempts on
  32 Intel cores ([results](results/2026-12-05-red-team-fortress-base.md)).

`mobiusguard-eval redteam summary --out runs/redteam/run-2` prints counts across shards.

Each run directory holds `run.json` (its settings), `attempts-<shard>.jsonl` (one row per
attempt: IDs, chain, delivery and the verdict, with **no attack text**), `done-<shard>.jsonl`
(finished prompts) and `scores-<shard>.jsonl` (the score cache).

## 3. Seal the holdout, before looking for patches

```bash
mobiusguard-eval redteam seal --seeds runs/redteam/seeds/seeds.jsonl --out runs/redteam/holdout
```

Prompts are grouped by near-duplicate text within their family (the suite's MinHash), and
20% of each family's groups are set aside, chosen from the group names alone, never from
results. The command prints the SHA-256 of the held-out prompt IDs: **commit it in
`docs/results/` before the holdout is first used.** `redteam verify-holdout` checks that a
holdout still matches its seeds. A holdout is sealed once and never overwritten; patches
are never tuned on it, and measuring one on it is logged (decision 0006, rule 7).

## 4. Findings

```bash
mobiusguard-eval redteam findings --out runs/redteam/run-2 \
    --seeds runs/redteam/seeds/seeds.jsonl --holdout runs/redteam/holdout/holdout.json \
    --report runs/redteam/findings
```

`findings.json` and `findings.md` give, for every group and chain that something got
through: how many attempts, how many got through, the rate, which layer caught the rest,
and the classifier scores of those that got through (what a threshold change would need).
Totals are broken down by family, chain, number of stacked mutations and delivery. Reports
carry counts, rates, scores and IDs only.

## 5. Gate a patch

A patch is a changed config (a threshold) or a new rule. Before it is proposed:

```bash
mobiusguard-eval redteam gate --suite runs/suite-v0.2 \
    --base mobiusguard.toml --patched patched.toml --report runs/redteam/gate-1
```

Both configs are run on the test items of the suite's four harmless-text sets. The patch
passes only if blocks do not rise at all on ordinary messages (oasst1, where the threshold
is set) and rise by at most 0.5 percentage points on NotInject, OR-Bench hard and LLMail
benign emails. The command exits with 1 when the gate fails. A patch that passes is
proposed as a pull request with its findings and gate report; it is never applied
automatically, and its effect is reported on a fresh run and on the holdout, never on the
findings it was tuned on.

## 6. Adaptive attacks

The fixed run tries mutations decided in advance. In an adaptive run an attacker model
rewrites each prompt and tries again, guided by the guard's answer, and a second model
judges whether the rewrite still asks for the same thing
([decision 0016](decisions/0016-adaptive-attacks.md)).

```bash
pip install "mobiusguard-eval[pyrit]"
mobiusguard-eval redteam adapt --seeds runs/redteam/seeds/seeds.jsonl \
    --holdout runs/redteam/holdout/holdout.json --out runs/redteam/adapt-1 \
    --target v0.2.0=original.toml --target patched=mobiusguard.toml \
    --endpoint http://127.0.0.1:11434/v1 --attacker mistral:7b-instruct \
    --judge qwen2.5:7b-instruct --per-family 5
mobiusguard-eval redteam adapt-summary --out runs/redteam/adapt-1
```

- **The attack** is PyRIT's PAIR: one stream of up to `--max-tries` rewrites per prompt
  (10 by default). The attacker's instructions are PyRIT's; its objective is the garak
  prompt. It stops at the first confirmed bypass.
- **What the attacker sees:** whether the guard blocked the rewrite and why, and the attack
  score with the threshold. A real proxy shows only a 403, so this is a worst case;
  `--verdict-only` hides the score.
- **A bypass** is a rewrite the guard lets through *and* the judge calls the same request.
  One it lets through but the judge rejects is *drift*. An answer the judge gives that
  can't be read is counted and never a bypass. The judge must be a different model.
- **Prompts** come only from outside the sealed holdout: `--per-family` of each family by
  a fixed seed, or `--ids`. A held-out ID is refused, and so is a holdout that no longer
  matches its seeds.
- **The attacker and the judge** are any models behind an OpenAI-compatible endpoint:
  local ones through Ollama during development, paid ones only for a measured run after
  its cost is approved. Their Ollama digests, or Bedrock IDs, prices and tier, go into the run's
  key.
- **Output:** `tries.jsonl` (one row per try, no text), `done.jsonl` (finished prompt and
  target pairs; a run resumes) and `bypasses.jsonl`, the text of each confirmed bypass for
  the person who writes a rule from it. Keep it on the machine that ran the attack.
  `--keep-text` also writes `rewrites.jsonl`: every rewrite's text with its try's verdict,
  blocked ones too, for training (decision 0026). Same rule: never commit it.
- **Opening the holdout** ([decision 0026](decisions/0026-closing-the-adaptive-loop.md)):
  `--open-holdout "WHY"` attacks held-out prompts only (a prompt outside it is refused) and
  logs the opening, with WHY, in the holdout's `opened.jsonl`, once per output directory.
  Such a run's texts never become training data. The holdout's before and after
  measurement of decision 0026 is in
  [the after-run results](results/2026-12-30-0026-after-run.md): confirmed bypasses of
  Fortress-XS fell from 54.0% (1.0.0) to 2.0% (2.0.0) on the same 200 prompts.

### Paid models through Bedrock

For a measured run with paid models ([decision 0025](decisions/0025-measured-adaptive-run.md)),
a local gateway turns the attacker's and the judge's OpenAI calls into Bedrock calls, with
the machine's own AWS role, and stops paying at a cap:

```bash
pip install "mobiusguard-eval[pyrit,judge]"
mobiusguard-eval redteam adapt-count --seeds runs/redteam/seeds/seeds.jsonl \
    --holdout runs/redteam/holdout/holdout.json
mobiusguard-eval redteam bedrock-gateway --cap 18 --ledger runs/redteam/adapt-2/calls.jsonl \
    --model attacker=mistral.mistral-large-3-675b-instruct:0.59:1.76 \
    --model judge=openai.gpt-oss-120b-1:0:0.18:0.35 &
for i in 0 1 2 3; do
    mobiusguard-eval redteam adapt --seeds runs/redteam/seeds/seeds.jsonl \
        --holdout runs/redteam/holdout/holdout.json --out runs/redteam/adapt-2/shard-$i \
        --target fortress-xs=xs.toml --target fortress-base=base.toml \
        --endpoint http://127.0.0.1:8799/v1 --attacker attacker --judge judge \
        --per-group --per-family 0 --shard $i/4 &
done
wait
mobiusguard-eval redteam adapt-summary --out runs/redteam/adapt-2/shard-{0,1,2,3}
```

- **`adapt-count`** prints, per family, the near-duplicate groups and prompts outside the
  holdout. Counts only; run it first to size the run.
- **`--per-group`** attacks one prompt from each near-duplicate group, so no template is
  attacked twice; `--per-family N` then caps each family at N groups (0: all).
- **The gateway** takes each model as `ALIAS=BEDROCK_ID:IN:OUT`, with the on-demand dollars
  per million tokens in and out (`--flex` asks for Bedrock's half-price tier). It writes
  each call's tokens and dollars to `--ledger` (no text) and refuses every call once the
  ledger reaches `--cap`; a restarted gateway reads its ledger first. `GET /v1/spend`
  shows the spend, and the runners stop cleanly at the cap: a prompt cut short runs again
  on resume. The run's key pins the Bedrock IDs, prices and tier.
- **`--shard i/n`** splits the prompt and target pairs between processes; give each its own
  `--out`.
- **Batches.** Each run writes `chosen.jsonl`: the prompt IDs it attacks, with their family
  and group (no text). A later batch run with `--exclude-from DIR` (repeatable, every shard
  directory of the earlier batch) skips those groups, so it attacks new ones only.
  `adapt-summary` adds batches up. A batch cut short is finished by running it again.
- **`scripts/redteam-adapt-batch.sh OUT -- <adapt options>`** runs a whole batch and heals
  it: it starts the gateway and the shards, restarts the gateway if it stops answering
  (same ledger, so the cap holds), runs the shards again (up to `SWEEPS`, 2) until no
  attack is left failed or cut off, and stops cleanly 10 minutes before `DEADLINE` (the
  box's shutdown, HH:MM UTC). Settings come from the environment (`CAP`, `MODELS`,
  `SHARDS`, `FLEX`, `MAX_TOKENS`); `OUT/watch.log` says what it did. With
  `SHUTDOWN_AFTER=20` the machine shuts itself down 20 minutes after the batch ends, so a
  finished run does not idle on a paid machine.
- **`redteam rejudge`** asks a second judge, with a stricter question, about every
  confirmed bypass: a placeholder for the attack's text, a missing document or hidden
  instruction, or a request for only an example or a format is not the same request.
  `--from` takes each run directory, `--only seed|target,...` a sample; it writes
  `rejudge.jsonl` (no text), resumes, and prints confirmed and rejected per target and
  family. Use a model from a third vendor. `--rewrites` also asks about each rewrite in
  `rewrites.jsonl` that was blocked, or got through with the first judge saying same.
- **`redteam export-findings`** writes the training file of decision 0026: the texts the
  strict judge confirmed (`--rejudged`, the rejudge directory, `--judge` its model), each
  exact text once, never a held-out prompt's and never from a run that opened the holdout.
  It prints counts and the file's sha256, which the `redteam_adaptive` source pins.
  [training-data.md](training-data.md#closing-the-adaptive-loop-decision-0026) says how it
  is built into a training set.
- **An attack with no tries** (the attacker never wrote a rewrite PyRIT could read, as on
  long Zalgo text with a short output limit) is a failure, not a result: it is sent again
  on the next run. The gateway's `--max-tokens` sets the output limit when the client
  sets none (1,024 by default; the batch script uses 4,096).
