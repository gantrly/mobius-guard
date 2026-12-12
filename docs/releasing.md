# Releasing

For maintainers. The three packages are released together, with one version, from a tag.

## Once: PyPI trusted publishing

1. **A PyPI account** at <https://pypi.org/account/register/> with a verified email and
   two-factor authentication (PyPI requires 2FA to publish).
2. **Three pending publishers**, one per package, at
   <https://pypi.org/manage/account/publishing/> → *Add a new pending publisher* → GitHub.
   PyPI accepts a publisher configuration for one project only, so each package publishes
   from its own GitHub environment:

   | PyPI Project Name | Owner | Repository name | Workflow name | Environment name |
   |---|---|---|---|---|
   | `mobiusguard-redact` | `gantrly` | `mobius-guard` | `release.yml` | `pypi-mobiusguard-redact` |
   | `mobiusguard` | `gantrly` | `mobius-guard` | `release.yml` | `pypi-mobiusguard` |
   | `mobiusguard-eval` | `gantrly` | `mobius-guard` | `release.yml` | `pypi-mobiusguard-eval` |

   A pending publisher reserves nothing: the project is created by the first upload. Upload
   soon after, or someone else can take the name.
3. **The three environments** in the GitHub repository (Settings → Environments → New
   environment), named as in the table: in each, tick *Required reviewers* and add
   yourself, and under *Deployment branches and tags* allow only tags matching `v*`. A
   release then waits for approval; GitHub lists the three environments in one *Review
   deployments* dialog, so they can be approved together. On GitHub's free plan, required
   reviewers work on public repositories only: create the environments after making the
   repository public.

No PyPI token is stored anywhere: the workflow proves who it is with GitHub's OIDC token.

4. **The container images** (from 0.3.1): the release pushes `ghcr.io/gantrly/mobius-guard`
   with the workflow's own token, so nothing is stored. After the first push, open the
   package on GitHub (organisation → Packages → mobius-guard → Package settings) and set
   its visibility to public; later releases keep it.

## Each release

A release is a pull request; merging it starts the release, and nothing reaches PyPI until
you approve it.

1. On a branch, set the version in the three `__init__.py` files (`__version__`) and the
   ranges between the packages in `packages/mobiusguard/pyproject.toml` and
   `packages/mobiusguard-eval/pyproject.toml` (`>=X.Y.Z,<X.Y+1`, so upgrading one package
   brings the others' fixes too); a test fails if they disagree.
2. Rename the changelog's `## Unreleased` section to the version and date:
   `## 0.2.0 (2026-12-01)`, and start a new, empty `## Unreleased` above it. Until the
   version has a dated section, merging does not release anything.
3. `uv lock`, `make check`, and `uv build --all-packages && scripts/check_dist.sh dist`.
4. Open the pull request (label it, put it on the release's milestone) and merge it.
5. **Tag release** (`.github/workflows/tag-release.yml`) sees a ready version without a tag
   on `main`, creates the tag `vX.Y.Z` on the merge commit and starts **Release** on it.
6. Release runs the checks again, checks the tag against every package version, builds,
   tests the wheels in a clean environment, attests where they were built, then waits:
   approve the three `pypi-*` deployments in the one *Review deployments* dialog. If an
   upload fails, re-run the failed job: files already on PyPI are skipped.
7. The container job pushes the two images to `ghcr.io/gantrly/mobius-guard` (the version
   tag and `latest`, and the same with `-onnx` / `onnx`), each with provenance and an SBOM.
8. The last job creates the GitHub release: the changelog entry, install lines, the
   generated list of merged pull requests (grouped by label, `.github/release.yml`) and the
   wheels and sdists. Two more files carry the build provenance:
   `mobius-guard-vX.Y.Z.sigstore.json` (the Sigstore bundle) and `….intoto.jsonl` (its
   in-toto envelope). Check a file online with
   `gh attestation verify <file> -R gantrly/mobius-guard`, or offline with
   `--bundle mobius-guard-vX.Y.Z.sigstore.json`. PyPI also shows a PEP 740 attestation for
   each file. Announce the release in Discussions → Announcements and close the milestone.

A maintainer can still release by hand by pushing a `v*` tag; only admins and GitHub
Actions may create those tags (the *release tags* ruleset).

## After each release: every place it shows

A release reaches more than PyPI. Check each place, in this order, and tick it in the
release PR. Pages that are built from a file in this repository are updated by editing
that file in a PR first, then publishing it, so the repository stays the source.

| # | Where | What to check or do | Source in the repo |
|---|---|---|---|
| 1 | **PyPI** (3 packages) | The version, and the page: PyPI shows the package README *as it was in the release*. A README change reaches PyPI only with the next release | `packages/*/README.md` |
| 2 | **GitHub release** | Created by the workflow: notes, wheels, provenance files | `CHANGELOG.md`, `scripts/release_notes.py` |
| 3 | **Container images** | `ghcr.io/gantrly/mobius-guard:X.Y.Z` and `:X.Y.Z-onnx` pull without logging in (the package is public) | `Dockerfile`, `release.yml` |
| 4 | **README** | Results, quickstart, roadmap timeline and docs list match the release | `README.md` |
| 5 | **Guides** | Settings, numbers and versions in quickstart, configuration, deploy, threat model, red-team and ROADMAP | `docs/` |
| 6 | **Hugging Face model cards** | Numbers, charts (`assets/`), limits and `model-index` scores match the repository | `model-cards/*.md`, `docs/assets/` |
| 7 | **Hugging Face org page** | The `gantrly/README` Space | `spaces/org-card/README.md` |
| 8 | **Demo Spaces** | `gantrly/fortress-xs` and `gantrly/fortress-base` serve the same page (each opens with its own model) and load every published model at the pinned commit; try each example in both, and keep each Space's thumbnail numbers current | `spaces/fortress-xs-demo/` (the page), `spaces/fortress-base-demo/` (its card), `scripts/brand/*thumbnail.html` |
| 9 | **Hugging Face collection** | "Mobius Guard" lists every model and Space | – |
| 10 | **Website** (`mobius.gantrly.com`) | Built in `gantrly/gantrly` (`apps/mobius`): move its `mobius-docs.json` to the new tag so the docs pages follow the release; after a new Fortress model, the live demo's pinned files and thresholds as in the demo Spaces; the home page's numbers | `apps/mobius` in gantrly/gantrly (its guides are this repository's `docs/`) |
| 11 | **GitHub About** | Description and website name the current models | repository settings |
| 12 | **Announcement** | Discussions → Announcements: what is new, how it was measured, corrections, install lines | – |
| 13 | **Milestone** | Closed | – |

Before replacing a page on Hugging Face, download the live copy and compare it with the
version last uploaded from the repository, so that an edit made there is not lost.

## Publishing a new model

A model release is its own step, before the package release that offers it.

1. **The release check:** the release gate, run once on the final halves (decisions 0021,
   0022), the export with its parity check against PyTorch, the CPU latency on the release
   files, and the runtime check through the proxy's own loader. Write the results note.
2. **The comparison:** score the published detectors on the same final halves, each as its
   card documents. Check what each one trained on (its published training data or card);
   mark those numbers † and leave them out of averages (`docs/datasets.md`). Draw the
   charts with `scripts/release_charts.py`, render the PNGs with
   `scripts/brand/chart_pngs.cjs`, and look at them before publishing.
3. **The card:** `model-cards/<model>.md`, with numbers from step 1 only, limits, training
   data and licences, and `model-index` scores. Links point at `main` once the work is
   merged; before that, at a commit.
4. **Upload** to `gantrly/<model>` from the maintainer's machine. The Hugging Face token
   never goes to a training box. Keep the release files and their SHA-256 sums in the
   release archive.
5. **Pin it:** the model's Hugging Face commit in `packages/mobiusguard/src/mobiusguard/classifier.py`,
   with a test. Check a fresh download, with no token, at that commit, through the proxy.
6. **Every place it shows:** the README, both kinds of cards, the org page, the demo, the
   collection and the changelog (the table above), then a package release so the proxy
   offers it.
