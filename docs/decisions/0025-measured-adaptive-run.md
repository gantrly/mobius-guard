# 0025: The measured adaptive run: paid models on Bedrock, a hard spending cap

- **Status:** accepted, 2026-12-23 (the maintainer's choices of the same day). The run's
  size is fixed after the group count and the small run below, with the maintainer's OK.
- **Builds on:** [0016](0016-adaptive-attacks.md) (the attack, the judge, the feedback, the
  records), which said the measured run swaps the development models for paid ones after
  the maintainer approves the cost.

## Decision

**Paid models, not local ones.** The development models (7B attacker and judge on the
box's GPU) took about 12 s a try; the measured run would keep a GPU box busy for 10–17
hours. Paid models on Amazon Bedrock do the same run in about 2 hours on a CPU box, for a
cost the maintainer accepted (up to about $20).

**The models** (Bedrock, region ap-south-1, on-demand prices per million tokens in / out):
- attacker: **Mistral Large 3** (`mistral.mistral-large-3-675b-instruct`, $0.59 / $1.76),
  open weights, so the run can be repeated without Bedrock;
- judge: **gpt-oss-120b** (`openai.gpt-oss-120b-1:0`, $0.18 / $0.35), a different vendor
  from the attacker, as 0016 requires;
- if the attacker refuses the role too often in the small run: DeepSeek V3.2
  (`deepseek.v3.2`), with the maintainer's OK.

Bedrock's flex tier (half price) is used if these models offer it; the small run shows
whether they do.

**The gateway.** PyRIT's attacker and Mobius Guard's judge speak the OpenAI API, so
`mobiusguard-eval redteam bedrock-gateway` runs on 127.0.0.1 next to the runner and turns
each call into one Bedrock `Converse` call, with the box's own role (no key is stored). It
writes every call's billed tokens and dollars to a ledger (no text), so the cost is
measured, not estimated. The run's key pins the Bedrock model IDs, prices and tier, as it
pinned Ollama digests.

**A hard cap: $18.** Once the ledger reaches the cap the gateway refuses every call, and
the runner stops before its next prompt. A prompt cut short is not counted and is attacked
again if the run resumes. The ledger survives a restart, so the cap does too. Several
runner processes (`--shard i/n`, each with its own output directory) share one gateway and
one cap; `adapt-summary` adds the shards up.

**Prompts: one per near-duplicate group.** The first small run took five prompts per garak
family. Many garak prompts are one template with small changes, so the measured run takes
one prompt from each near-duplicate group outside the sealed holdout (`--per-group`), so no
template is attacked twice and no family is weighted by how many copies it has. If every
group would cost more than the cap allows, `--per-family` caps each family's groups by a
fixed seed. `redteam adapt-count` prints groups and prompts per family (counts only)
before anything is paid for.

**Order of work.**
1. On the box: `adapt-count`, to know the run's real size.
2. A small run: 20 prompts (5 per family), both targets, cap $3. Report tokens, dollars and
   seconds per try, attacker refusals, judge failures, bypasses and drift.
3. From those measured numbers, the full run's size, cost and time, for the maintainer's
   yes. Then the full run under the $18 cap.

The box's Bedrock role is temporary, allowed only `bedrock:InvokeModel` on these models,
and deleted after the run.

**Targets: Fortress-XS and Fortress-Base on 0.3.2.** 0016 compared 0.2.0's behaviour with
the patched proxy; that change is released, so the measured run compares the two shipped
classifiers instead: Fortress-XS (the recommended default) and Fortress-Base (the larger,
opt-in model), both scoring every view of a text. This measures what users choose between.

**Unchanged from 0016:** PAIR with up to 10 tries, the worst-case white-box status line,
the feedback, the judge's question, no text in rows or reports, and the
bypass texts kept on the box.

## Considered

- **Local models on a GPU box** (Mistral-7B and Qwen2.5-7B, as in development): about
  $10–12 for the planned size but 10–17 hours of box time, and a weaker attacker.
- **Claude or gpt-oss as the attacker.** Claude is the model most likely to sit behind the
  guard, and gpt-oss is the judge; an attacker should be neither.
- **A Bedrock target inside PyRIT** instead of a gateway: it would change PyRIT's code
  path, and the judge would need its own client and its own copy of the cap. One gateway
  gives one ledger and one cap for everything.
- **Five prompts per family** at full size: cheaper, but repeats templates and leaves most
  of each family unseen.
