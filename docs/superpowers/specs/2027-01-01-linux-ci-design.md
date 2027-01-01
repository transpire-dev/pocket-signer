# Move CI and Release Workflows off macOS Runners

Date: 2027-01-01
Status: Approved

## Intent and Why

GitHub Actions `macos-latest` runners are severely constrained right now — recent docs-only pushes queued up to 47 minutes or timed out waiting for macOS runners. Every workflow job that does not strictly require Apple's OS/SDKs should run on `ubuntu-latest`, leaving `macos-latest` solely for work that genuinely cannot run on Linux.

## Goals, Non-Goals, and Anti-Goals

### Goals
1. **Zero macOS runners for Go, docs, and release-script CI:** Remove `Go (macos-latest)` from `.github/workflows/ci.yml` and run all Go verification (including the `cbridge` C-archive ABI harness and `GOOS=darwin` cross-vet/cross-build) on `ubuntu-latest`.
2. **Mac-only Swift CI gated on iOS changes:** Run `Swift (PocketSignerKit)` on `macos-latest` only when `ios/**` changes (or on manual `workflow_dispatch`), with PR concurrency cancellation so stacked pushes do not queue redundant macOS jobs.
3. **Zero macOS runners for host CLI releases:** Move both `sign` and `notarize` in `.github/workflows/release.yml` from `macos-latest` to `ubuntu-latest` using `rcodesign` (`apple-codesign` 0.29.0), preserving the existing `build` -> `sign` -> `notarize` -> `publish` security boundaries.

### Non-Goals
- Porting `PocketSignerKit` (which tests `CryptoKit`, `LocalAuthentication`, and `Security`) to Linux Swift.
- Changing release artifact formats, naming, attestation, or GitHub Environment (`release`, `publish`) secrets/variables.
- Building or signing the iOS `.ipa` in GitHub Actions.

### Anti-Goals
- Reducing test coverage: the `cbridge` C-archive ABI test must run on Linux in CI rather than silently skipping.
- Running unverified downloaded binaries inside the `release` environment: `rcodesign` must be pinned to a specific version (`0.29.0`) and verified against its SHA-256 digest before execution.
- Weakening release secret isolation: `DEVELOPER_ID_P12` and `DEVELOPER_ID_P12_PASSWORD` remain scoped to `sign`, and `notarize` remains a separate retryable job that only reads `NOTARY_KEY`.

## Constraints
- `PocketSignerKit` imports `CryptoKit`, `LocalAuthentication`, `Security`, `Observation`, and `Darwin`, so `swift test` must stay on `macos-latest`.
- `main` has no branch protection or rulesets requiring `Swift (PocketSignerKit)` to run on every commit.
- Existing `release` environment secrets (`DEVELOPER_ID_P12`, `DEVELOPER_ID_P12_PASSWORD`, `NOTARY_KEY`) and variables (`NOTARY_KEY_ID`, `NOTARY_ISSUER_ID`) must continue to work with no manual GitHub Settings changes.
- All tracked `.sh`, `.yml`, and `.go` files must pass `./scripts/check-license-headers.sh`.

## Approaches Considered

### `ci.yml`
Single sensible approach: consolidate Go testing, `cbridge` C-archive linking, and `GOOS=darwin`/`GOOS=linux` cross-vet/cross-build onto `ubuntu-latest`, and gate `Swift (PocketSignerKit)` behind a fast Linux path-detection job (`ios/**`) plus `workflow_dispatch`.

### `release.yml`
1. **Keep `sign` on `macos-latest`, move `notarize` to `ubuntu-latest` with a small Go Notary API v2 client:**
   - Keeps Apple's native `codesign` on a short (~20s) macOS job and eliminates the second macOS runner (and its 200-minute wait).
   - Trade-off: still requires a macOS runner for every release.
2. **Move both `sign` and `notarize` to `ubuntu-latest` using `rcodesign` (`apple-codesign` 0.29.0) — chosen:**
   - Eliminates macOS runners from `release.yml` completely.
   - Trade-off: introduces a pinned third-party static Rust binary (`rcodesign`) into the `release` signing job and relies on `rcodesign verify` instead of Apple's `codesign --verify --strict` in CI. Historical Go Mach-O signing issues (`indygreg/apple-platform-rs` #17, #18) were fixed in `0.19+`, and our release binaries are pure Go (`CGO_ENABLED=0`) stripped with `-ldflags="-s -w"`.
3. **Merge `sign` + `notarize` into a single `macos-latest` job (rejected):**
   - Still holds a macOS runner for up to 3 hours if Apple notarization stalls and combines `.p12` signing with the long wait.

## Design

### 1. C Bridge Test on Linux (`mobile/cbridge/cbridge_test.go`)
- Remove the `runtime.GOOS != "darwin"` early skip in `TestCBridgeArchiveAndHeaderABI`.
- Select the C compiler and link flags by `runtime.GOOS`:
  - `darwin`: `clang` with `-framework CoreFoundation -framework Security -framework SystemConfiguration -lresolv`.
  - `linux`: `cc` (respecting `CC` if set) with `-lpthread -lm` (plus any linker flags needed on `ubuntu-latest`).
  - Other OSes: skip cleanly.

### 2. CI Workflow (`.github/workflows/ci.yml`)
- Add `workflow_dispatch` trigger (with optional input or defaulting to running Swift on manual dispatch) and PR `concurrency` (`group: ci-${{ github.workflow }}-${{ github.ref }}`, `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`).
- Replace the `go` OS matrix with a single `Go (ubuntu-latest)` job running:
  - `go vet ./...`
  - `GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go vet ./...`
  - `GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go vet ./...`
  - `go test -race ./...`
  - `go test -tags cbridge -race ./mobile/cbridge`
  - Cross-builds for `linux/amd64`, `linux/arm64`, `darwin/amd64`, and `darwin/arm64` (`./cmd/pocket-signer` and `./cmd/pocket-signer-sim`).
- Add a fast `changes` job on `ubuntu-latest` (using `git diff` against the PR base SHA or push before-SHA, falling back to `true` on initial push/force-push/`workflow_dispatch`) that outputs `ios=true|false` for `ios/**`.
- Gate `swift` (`runs-on: macos-latest`) on `needs: changes` and `if: needs.changes.outputs.ios == 'true'`.

### 3. Linux Release Signing & Notarization (`deploy/release/` and `.github/workflows/release.yml`)
- Pin `apple-codesign` (`rcodesign`) `0.29.0` (`x86_64-unknown-linux-musl.tar.gz`) with its verified SHA-256 digest in a dedicated install helper or script step in `release.yml` (downloading from `indygreg/apple-platform-rs` releases and checking `sha256sum -c` before extracting).
- Replace the macOS-only `security`/`codesign`/`ditto`/`xcrun notarytool` commands in `deploy/release/macsign.sh` (or add a clean `rcodesign`-backed `deploy/release/macsign.sh` supporting `sign`, `submit`, and `finish` on Linux and macOS without Keychain plumbing):
  - `sign`: signs each binary with `rcodesign sign --p12-file ... --p12-password-file ... --code-signature-flags runtime --binary-identifier dev.transpire.pocketsigner.cli` (using Apple's default TSA `http://timestamp.apple.com/ts01`), verifies with `rcodesign verify`, and confirms `go version -m` still succeeds.
  - `submit`: packages signed binaries into a `.zip` (preserving parent directories with `zip`), encodes `NOTARY_KEY` + `NOTARY_KEY_ID` + `NOTARY_ISSUER_ID` into a throwaway API key JSON via `rcodesign encode-app-store-connect-api-key`, runs `rcodesign notary-submit` (no wait), and prints only the submission ID on stdout.
  - `finish`: encodes the throwaway API key JSON, runs `rcodesign notary-wait --max-wait-seconds ...` on the submission ID, and on failure fetches and prints `rcodesign notary-log` before exiting non-zero.
- Update `.github/workflows/release.yml` so both `sign` and `notarize` run on `ubuntu-latest`, removing throwaway macOS Keychain steps and preserving `if: always()` cleanup of temporary `.p12`, password, `.p8`, and API key JSON files. Keep `bad_notary_key` failure-path testing working.
- Update `deploy/release/test_release_scripts.sh` and `docs/releasing.md` to match.

## Left to the Builder / Verification
- Confirm exact `rcodesign 0.29.0` CLI flags and stdout/stderr output format (especially extracting the submission UUID from `rcodesign notary-submit` and failure handling in `rcodesign notary-wait` / `notary-log`).
- Smoke-test `rcodesign 0.29.0` locally on macOS against freshly cross-compiled `darwin/arm64` and `darwin/amd64` `pocket-signer` binaries: verify `rcodesign sign` + `rcodesign verify`, Apple's `codesign --verify --strict`, `go version -m`, and executing the signed `darwin/arm64` binary.
- Run `go test -race ./...`, `go test -tags cbridge -race ./mobile/cbridge`, `./scripts/check-license-headers.sh`, and `./deploy/release/test_release_scripts.sh`.
