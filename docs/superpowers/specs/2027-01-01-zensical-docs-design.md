# Zensical Documentation Site Design

## Intent & Why

[README.md](../../../README.md) has grown to 213 lines covering setup, algorithms, short-lived certificates, push notification modes, security model, simulator usage, and backup strategy, while standalone guides ([docs/macos.md](../../macos.md), [docs/extensions.md](../../extensions.md), [docs/releasing.md](../../releasing.md), [ios/README.md](../../../ios/README.md)) are accumulating without a unified navigation structure or versioned site.

Setting up Zensical on Read the Docs (following the pattern in `../pymantic`) gives `pocket-signer` a searchable, versioned documentation site now, slims `README.md` back down to a clear GitHub landing page, and creates clean homes for upcoming documentation (such as hosted push-notification subscriptions and paper recovery) without building a separate Astro marketing site prematurely.

## Goals

- Build and publish `docs/` with Zensical (`zensical build --clean --strict`) on Read the Docs via `.readthedocs.yaml`.
- Slim `README.md` down to a concise landing page (~70–85 lines) pointing to the Read the Docs site.
- Reorganize existing documentation into clear topical pages under `docs/` without inventing undocumented features.
- Validate the docs build automatically in GitHub Actions CI (`.github/workflows/ci.yml`).
- Keep `zensical.toml` host-agnostic so migrating to GitHub Pages, Cloudflare Pages, or an Astro marketing site later is a low-friction swap.

## Non-Goals & Anti-Goals

- **Non-goal:** Building a separate Astro marketing site or content-sync repo (deferred until a dedicated product landing page is needed).
- **Non-goal:** Writing brand-new Linux (`systemd`) guides or a full CLI flag reference right now while CLI flags and push modes are still evolving.
- **Anti-goal:** Publishing internal brainstorming specs/plans (`docs/superpowers/`) or stale pre-implementation notes (`docs/design.md`, which still references `gomobile` and P-256-only Secure Enclave) onto the public user docs site.
- **Anti-goal:** Breaking links when pages are built by Zensical (`../internal/...` or `../README.md` links fail outside GitHub).

## Constraints

- **Worktree & branch:** Build in `.worktrees/zensical-docs` on branch `wip/zensical-docs` branched from `origin/main` (including the merged Homebrew tap docs at `0a5cb4d`, independent of `wip/ios-paper-recovery`).
- **SPDX license headers:** `./scripts/check-license-headers.sh` enforces `Copyright 2027 Gavin Carothers` + `SPDX-License-Identifier: Apache-2.0` on all tracked `*.yaml` / `*.yml` files, including `.readthedocs.yaml` and `.github/workflows/ci.yml`.
- **Strict docs builds:** `python -m zensical build --clean --strict` must pass with zero warnings or errors locally, in GitHub Actions CI, and on Read the Docs.
- **Static link hygiene:** Links inside `docs/` must either target other pages in `docs/` or use full GitHub URLs (`https://github.com/transpire-dev/pocket-signer/blob/main/...`) for source files outside `docs/`.

## Approaches Considered

1. **Focused restructure (selected):** Slim `README.md` to a landing page, split existing README sections into topical `docs/` pages, fold in `docs/macos.md`, `docs/extensions.md`, `docs/releasing.md`, and `ios/README.md`, and add Zensical + `.readthedocs.yaml` + CI build check.
   - *Trade-off:* Directly solves the overgrown README and sets up clear homes for upcoming docs (including paid push subscriptions).
2. **Minimal lift-and-shift:** Add Zensical + `.readthedocs.yaml` around existing `docs/*.md` while leaving `README.md` mostly intact.
   - *Trade-off:* Minimal conflict with `homebrew-tap`, but leaves certificates, push modes, security model, and simulator trapped in `README.md` rather than searchable in Read the Docs.
3. **Full restructure + new Linux & CLI reference guides:** Approach 1 plus newly authored Linux setup and full CLI command/flag documentation.
   - *Trade-off:* Complete reference on day one, but adds high authoring and maintenance overhead while CLI flags and push flows are still changing quickly.

**Decision:** Gavin picked **Approach 1 (Focused restructure)**, hosted on **Read the Docs** (versioned docs via `.readthedocs.yaml`), branched from **`main`** in a fresh worktree, deferring Astro until later.

## Decided Design

### Build & Hosting Configuration

- **`docs/requirements.txt`**: Pin `zensical==0.1.8` (matching `../pymantic`, without `mkdocstrings-python`).
- **`.readthedocs.yaml`** (with Apache-2.0 SPDX header): Ubuntu 24.04, Python 3.14, `pip install -r docs/requirements.txt`, `python -m zensical build --clean --strict`, copy `site/` to `$READTHEDOCS_OUTPUT/html/`.
- **`zensical.toml`**:
  - `site_name = "Pocket Signer"`
  - `site_description = "iPhone-backed SSH and short-lived certificate signer for post-quantum hybrid and NIST P-384/P-521 keys."`
  - `site_url = "https://pocket-signer.readthedocs.io/en/latest/"` *(our default call; confirm or update if RTD slug differs)*
  - `repo_url = "https://github.com/transpire-dev/pocket-signer"`
  - `use_directory_urls = false` (matching `../pymantic`)
  - `exclude_docs` excluding `superpowers/`, `requirements.txt`, and `design.md` *(our call: keeps historical Dec 30 notes in git without publishing outdated `gomobile`/P-256 claims)*
  - Theme features matching `../pymantic`: `["navigation.sections", "navigation.top", "navigation.footer", "toc.follow"]`, plus `toc` (`toc_depth = 2`, `permalink = true`), `admonition`, `pymdownx.highlight`, `pymdownx.superfences`.
- **`.gitignore`**: Add `/site/` and `/.cache/` (matching `../pymantic`).
- **`.github/workflows/ci.yml`**: Add a lightweight `docs` job on `ubuntu-latest` (Python 3.14, `pip install -r docs/requirements.txt`, `python -m zensical build --clean --strict`).

### Site Navigation & Content Mapping

```text
Home (index.md)                     — pitch, newcomer note, supported algorithms, where to go next
Getting started/
  Quickstart (quickstart.md)        — iOS app, host CLI install (Homebrew / prebuilt / Go / source), start agent, pair
  macOS setup (macos.md)            — existing guide, updated internal links & trimmed overlap
  Short-lived certificates (certificates.md) — daily cert concept, authorized_keys / TrustedUserCAKeys, cert mint
Security & operations/
  Push & wake-up (push.md)          — none, ntfy, direct APNs, webhook, TestFlight note (future home for hosted push)
  Security model (security.md)      — SE vs Keychain, phone-verified payloads, tailcat/DERP, PQ roadmap, backup & revocation, vulnerability reporting link
  Headless simulator (simulator.md) — pocket-signer-sim dry-run workflow
Contributing & building/
  Inspection extensions (extensions.md) — existing guide, rewritten source links to GitHub URLs
  Building the iOS app (ios.md)     — consolidated from ios/README.md (leave a concise pointer in ios/README.md)
  Cutting a release (releasing.md)  — existing guide, rewritten workflow link to GitHub URL
```

- **`README.md`**: Slimmed to pitch, newcomer note, supported algorithms table, concise 4-step quickstart summary, documentation link (`https://pocket-signer.readthedocs.io/en/latest/`) + local docs build snippet, and Apache-2.0 license.
- **`ios/README.md`** *(our call)*: Replace duplicated build instructions with a concise overview and link to `docs/ios.md` (and the hosted Read the Docs page) so there is a single source of truth.

## Left to the Builder

- Exact prose tightening when splitting `README.md` into `index.md`, `quickstart.md`, `certificates.md`, `push.md`, `security.md`, and `simulator.md` (preserving all technical details verbatim—no lost commands, flags, or security caveats).
- Converting GitHub-style blockquote callouts (`> **Note:** ...`) into clean Markdown or Zensical admonitions where appropriate.
- Verifying every internal cross-link and external GitHub source link, running `python -m zensical build --clean --strict`, running `./scripts/check-license-headers.sh`, and confirming existing Go tests remain green.
