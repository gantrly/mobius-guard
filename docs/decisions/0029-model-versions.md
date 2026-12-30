# 0029: Model versions are MAJOR.MINOR.PATCH

- **Status:** accepted, 2026-12-30 (the maintainer's call).
- **Builds on:** [0024](0024-fortress-base.md) (`fortress.json`),
  [0028](0028-fortress-xs-v2-gate-exceptions.md) (Fortress-XS v2).

## Context

`fortress.json` carried a whole number (`"version": 1`, then `2` for Fortress-XS v2). That
says a model is newer, not what a user has to do about it. Fortress-XS v2 changes how the
model is called (each text now carries a role mark, and tool results have their own
threshold), and the next retrain may not: the two need different numbers.

## Decision

A model's version is `MAJOR.MINOR.PATCH`, a string in `fortress.json`, judged by what
someone calling the model has to change:

| Part | Goes up when | The caller |
|---|---|---|
| MAJOR | How the model is called changes: input format (role marks), outputs or labels, what a score means, tokenizer, base model, a threshold the caller must apply | must change code or config, or the scores are read wrongly |
| MINOR | The model is retrained (new data, new recipe, new thresholds) and called exactly as before | changes nothing; the verdicts change |
| PATCH | The same trained weights: a new export, an INT8 fix, metadata or card fixes | changes nothing; the verdicts stay the same within the export check |

- **Numbers now:** Fortress-XS v1 and Fortress-Base v1 are `1.0.0`. Fortress-XS v2 is
  `2.0.0`: role marks and the tool-result threshold are a new way of calling it. The
  next retrain of either model called the same way is a minor version.
- **Where it shows:** `fortress.json` (`model-meta --version` refuses anything else), the
  model card's title, and a Hugging Face tag `vMAJOR.MINOR.PATCH` on the commit the proxy
  pins. Earlier commits get their tag (`v1.0.0`) when the next version is uploaded, so the
  old model stays easy to pin.
- **Files already published** keep their whole number until that model's next upload; the
  proxy does not read the field, so nothing changes for users.
- **The package version is separate.** It follows the proxy's API and settings under
  Semantic Versioning (`CHANGELOG.md`). Swapping the default model behind a pinned commit,
  with the proxy reading the new `fortress.json`, is a patch release (0.3.3 for
  Fortress-XS 2.0.0).

- **Every threshold lives in the model's `fortress.json`** (amended 2026-12-30). Fortress-XS
  1.0.0 was published before files carried their every-view threshold, so the proxy held
  it in code and applied it only to 1.0.0's files. **Fortress-XS 1.0.1** is a patch: the
  same weights, with that threshold (3.1107 at 1%, set 2026-11-10, decision 0015) in its
  `fortress.json` and its version as a string. The proxy drops the special case; the
  previous major version stays available as `classifier = "fortress-xs-1"`, pinned to the
  1.0.1 commit. Upload order: 1.0.1, then 2.0.0, each tagged.

## Considered

- **Keep the whole number:** simplest, but a retrain and a new input format look the same.
- **The package version as the model version:** ties a retrain to a proxy release and
  says nothing to someone who loads the model file directly.
- **Dates (`2026.12.29`):** say when, not what changed for the caller.
