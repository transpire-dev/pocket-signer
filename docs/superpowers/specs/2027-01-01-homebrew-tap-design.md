# Homebrew Tap for `pocket-signer` — Design

**Date:** 2027-01-01  
**Branch / Worktree:** `homebrew-tap` (`.worktrees/homebrew-tap`)

## Intent

Make installing and running `pocket-signer` on macOS (and Linuxbrew) a single `brew install transpire-dev/tap/pocket-signer` command backed by the signed and Apple-notarized release binaries, with `brew services start pocket-signer` as an ergonomic alternative to hand-writing a `launchd` plist. Keep `transpire-dev/homebrew-tap` updated automatically from `release.yml` on every stable release.

## Goals, Non-Goals, and Anti-Goals

**Goals**
- Publish `Formula/pocket-signer.rb` in a dedicated public org tap repository (`transpire-dev/homebrew-tap`), installing prebuilt release tarballs (`darwin-arm64`, `darwin-amd64`, `linux-amd64`, `linux-arm64`) verified against `SHA256SUMS`.
- Include a Homebrew `service` block (`brew services start pocket-signer`), `caveats` covering `SSH_AUTH_SOCK` / `IdentityAgent` and `pocket-signer pair`, and a `test` block verifying `pocket-signer version`.
- Add tested release scripts in `pocket-signer` (`deploy/release/render-homebrew-formula.sh` and `deploy/release/update-homebrew-tap.sh`) and wire them into the `publish` job in `.github/workflows/release.yml` for stable releases only.
- Update `README.md`, `docs/macos.md`, and `docs/releasing.md` to document Homebrew install, `brew services`, avoiding duplicate `launchd` agents, and configuring `HOMEBREW_TAP_TOKEN`.
- Seed `transpire-dev/homebrew-tap` (`README.md`, `LICENSE`, `Formula/pocket-signer.rb`) with `v0.1.2` so installs work immediately once merged.

**Non-Goals**
- Packaging `pocket-signer-sim` in the tap (remains source-built for local dry-runs).
- Publishing `-beta.N` prereleases to the default `pocket-signer` formula.
- Submitting to `homebrew-core` (pre-1.0, and `homebrew-core` builds from source rather than shipping Apple-notarized binaries).
- Adding other `transpire-dev` tools (such as `allmyram`) to `transpire-dev/homebrew-tap` in this change.

**Anti-Goals**
- Silently skipping tap updates on a stable release when `HOMEBREW_TAP_TOKEN` is unset or broken. The `publish` job checks for `HOMEBREW_TAP_TOKEN` before tagging or publishing the GitHub Release so a missing secret fails closed.
- Putting `HOMEBREW_TAP_TOKEN` into git remote URLs, command-line arguments, or logs. Authentication passes via an HTTP authorization header from the environment.

## Constraints

- Homebrew expands `brew tap transpire-dev/tap` to `https://github.com/transpire-dev/homebrew-tap`.
- `publish` in `.github/workflows/release.yml` runs on `ubuntu-latest` inside the owner-approved `publish` environment.
- Release tarballs unpack a single top-level directory (`pocket-signer-vX.Y.Z-<target>/`) containing `pocket-signer` and `LICENSE`, which Homebrew strips automatically during extraction.
- All tracked `.sh` and `.yml` files in `pocket-signer` must carry `Copyright 2027 Gavin Carothers` and `SPDX-License-Identifier: Apache-2.0` headers (`./scripts/check-license-headers.sh`).
- Changes to `.github/workflows/release.yml` stay scoped to the `publish` job to avoid merge conflicts with concurrent work on `wip/linux-ci`.
- Add `.worktrees/` to `.gitignore` on this branch.

## Approaches Considered

### Tap Repository Location
1. **In-repo tap (`Formula/pocket-signer.rb` inside `transpire-dev/pocket-signer`):** Zero extra repos or cross-repo secrets, but Homebrew requires an explicit URL (`brew tap transpire-dev/pocket-signer https://github.com/transpire-dev/pocket-signer && brew install pocket-signer`), breaking one-command `brew install`.
2. **Dedicated org tap (`transpire-dev/homebrew-tap`) — selected:** Enables standard `brew install transpire-dev/tap/pocket-signer` and scales cleanly to other `transpire-dev` CLIs later.

### Release Update Mechanism
1. **Auto-push from `release.yml`'s `publish` job — selected:** Uses a fine-grained PAT (`HOMEBREW_TAP_TOKEN`, scoped only to `Contents: write` on `transpire-dev/homebrew-tap`) stored in the owner-approved `publish` environment. Keeps the tap in lockstep with every stable release with no manual follow-up.
2. **Pull-based `workflow_dispatch` inside `transpire-dev/homebrew-tap`:** Avoids cross-repo PATs, but requires triggering a second workflow manually after every release.
3. **Local update script only:** Zero CI tokens, but easy to forget after cutting a release.

## Design Summary

### Formula (`Formula/pocket-signer.rb`)
- `class PocketSigner < Formula` with `desc`, `homepage "https://github.com/transpire-dev/pocket-signer"`, `version "X.Y.Z"`, and `license "Apache-2.0"`.
- `on_macos` (`on_arm` → `darwin-arm64`, `on_intel` → `darwin-amd64`) and `on_linux` (`on_arm` → `linux-arm64`, `on_intel` → `linux-amd64`) blocks referencing `https://github.com/transpire-dev/pocket-signer/releases/download/vX.Y.Z/pocket-signer-vX.Y.Z-<target>.tar.gz` and its SHA-256 from `SHA256SUMS`.
- `def install`: `bin.install "pocket-signer"`.
- `service do`: `run [opt_bin/"pocket-signer", "agent"]`, `keep_alive true`, `log_path var/"log/pocket-signer.log"`, `error_log_path var/"log/pocket-signer.log"`.
- `caveats`: instructions for `brew services start pocket-signer`, pointing SSH at `~/.config/pocket-signer/agent.sock` (`IdentityAgent` or `SSH_AUTH_SOCK`), and `pocket-signer pair`.
- `test do`: `assert_match "pocket-signer v#{version}", shell_output("#{bin}/pocket-signer version")`.

### Release Scripts & Workflow (`pocket-signer`)
- `deploy/release/render-homebrew-formula.sh`: Takes `--version vX.Y.Z --checksums PATH [--repo OWNER/REPO] [--out PATH]`. Rejects non-stable tags and missing/malformed SHA-256 entries for any of the four targets. Emits a deterministic, `brew style`-clean Ruby formula.
- `deploy/release/update-homebrew-tap.sh`: Takes `--version vX.Y.Z --checksums PATH [--tap-repo OWNER/REPO | --tap-url URL] [--branch main]`. Clones the tap repo into a temp dir, renders `Formula/pocket-signer.rb`, commits (`pocket-signer: update formula to vX.Y.Z`) and pushes only if changed (idempotent on re-run). When authenticating to GitHub over HTTPS, uses `HOMEBREW_TAP_TOKEN` via `GIT_CONFIG_PARAMETERS` (`http.https://github.com/.extraheader`) rather than embedding credentials in the URL.
- `.github/workflows/release.yml` (`publish` job):
  - Before tagging/publishing, when `steps.channel.outputs.latest == 'true'`, verify `HOMEBREW_TAP_TOKEN` is non-empty (fail closed with an actionable error referencing `docs/releasing.md`).
  - After `Publish GitHub Release`, when `steps.channel.outputs.latest == 'true'`, run `deploy/release/update-homebrew-tap.sh --version "$VERSION" --checksums dist/release/SHA256SUMS`.
- `deploy/release/test_release_scripts.sh`: Tests `render-homebrew-formula.sh` (valid output, Ruby syntax check via `ruby -c` when installed, missing target, bad sha, prerelease rejection) and `update-homebrew-tap.sh` against a local bare git repo (initial push, idempotent second run, update to newer version).

### Documentation Updates
- `README.md`: Add Homebrew (`brew install transpire-dev/tap/pocket-signer`) as the top host CLI install option in Quickstart, keeping prebuilt tarballs, `go install`, and local build right below it.
- `docs/macos.md`: Make Homebrew + `brew services start pocket-signer` the recommended install and background-service path; keep the manual prebuilt tarball + `launchd` plist and Go install as clear alternatives, with a note not to run both `brew services` and the manual `org.pocketsigner.agent` plist simultaneously.
- `docs/releasing.md`: Document adding the `HOMEBREW_TAP_TOKEN` fine-grained PAT secret to the `publish` environment, explain that only stable releases update the tap, and show how to run `update-homebrew-tap.sh` manually if needed.

## Open Execution Detail
- Whether to create `transpire-dev/homebrew-tap` directly via `gh repo create` and seed it with `v0.1.2` as part of implementation, or stage the tap files locally for Gavin to create and push.
