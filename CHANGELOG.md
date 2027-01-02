# Changelog

All notable changes to Pocket Signer are documented in this file.

## [Unreleased]

### Added
- SSH agent upstream proxying: `pocket-signer agent --upstream-agent PATH` or `upstream_agent_path` in `config.json` (falling back to the original `SSH_AUTH_SOCK` when it is not its own socket) merges another agent's keys into listings, forwards signing for unknown keys, and forwards mutations and extensions while rejecting self-proxy loops.
- Automatic agent-side ephemeral certificate provisioning and reuse: `cert mint --load-agent` asks the running agent through its control socket, which returns a valid matching in-RAM certificate without waking the paired phone or requests a fresh certificate signature over the existing `tailcat` connection when none is available.
- iOS/iPadOS offline paper recovery (`PSREC1`) for `ssh-mldsa87-p384`: 40-byte BIP-350 Bech32m derived-seed format backed by stateless `ps_argon2id_derive` (`64 MiB`, `t=3`, `p=4`) and CryptoKit HKDF-SHA512, archival `595 × 792 pt` vector PDF / AirPrint sheet with Version 5-Q QR and `SF Mono` fallback, mandatory scan-back verification, public-only `PaperBackupStore`, authoritative fail-closed `key-provenance.json` with persistent red "Here Be Dragons" banners across iPhone and iPad UI, serialized per-host fingerprint sync, mode-isolated `QRScannerView`, and real Swift↔Go cross-language bridge verification (`scripts/test-paper-recovery-bridge.sh`, `docs/how-to/backup-and-recovery.md`, `docs/reference/paper-recovery-format.md`).
- Two-tab Diátaxis documentation site built with Zensical and published on Read the Docs (`.readthedocs.yaml`, `zensical.toml`, `docs/`, `scripts/check-docs.py`, and CI docs checks).
- Automated Homebrew tap formula rendering and publishing to `transpire-dev/homebrew-tap` on stable releases (`deploy/release/render-homebrew-formula.sh`, `deploy/release/update-homebrew-tap.sh`).

### Changed
- Moved Go CI (including the `mobile/cbridge` C-archive ABI harness, `GOOS=darwin` vet, and Linux/Darwin cross-builds) onto `ubuntu-latest` and gated macOS `Swift (PocketSignerKit)` CI on `ios/**` changes via `scripts/detect-ios-changes.sh` (`.github/workflows/ci.yml`).
- Moved release signing and Apple notarization off `macos-latest` onto `ubuntu-latest` using SHA-256-pinned `rcodesign` (`apple-codesign` 0.29.0) with fail-closed notary log verification (`.github/workflows/release.yml`, `deploy/release/`).

## [v0.1.2] - 2027-01-01

### Added
- Signed and Apple-notarized macOS (`darwin/arm64`, `darwin/amd64`) and Linux (`linux/amd64`, `linux/arm64`) GitHub Release workflow with `SHA256SUMS` and build-provenance attestations (`.github/workflows/release.yml`, `deploy/release/`, `docs/releasing.md`).
- Public TestFlight link and complete macOS setup guide (`docs/macos.md`), covering `launchd` LaunchAgent setup, `~/.ssh/config` `IdentityAgent`, OpenSSH 10.6 vs. Homebrew OpenSSH 10.7, and Git commit signing.
- Compiled-in payload and certificate inspection extension registry (`internal/inspect/` split into core `inspect.go`, pure OpenSSH `ssh.go`, and `ext_allmyram.go`, documented in `docs/extensions.md`) with monotonic security invariant enforcement.

### Changed
- Removed `pocket-signer cert mint --allmyram`; `allmyram` now manages day-key creation and renewal directly against `pocket-signer agent` via `SSH_AUTH_SOCK`.
- Hardened `allmyram` day-key certificate inspection to verify signed certificate scope (`UserCert`, sole principal `allmyram-day-key`, `<= 24h10m` lifetime, no critical options) and flag lookalike `KeyID` spoofing as `HighRisk`.

### Fixed
- Decoupled in-flight `Approve`/`Reject` RPCs from poll cancellation in `cmd/pocket-signer/e2e_test.go` to eliminate a sporadic `context canceled` race under parallel test load.

## [v0.1.1] - 2026-12-31

### Added
- Single-screen wide iPad landscape dashboard (`WideDashboardView`) with hoisted modal/dialog presentation in `ContentView` so rotating across portrait and landscape preserves open sheets and QR scanning.
- iPad camera orientation handling via iOS 17 `AVCaptureDevice.RotationCoordinator` in `QRScannerView`.
- Apple Privacy Manifest (`PrivacyInfo.xcprivacy`) and `ITSAppUsesNonExemptEncryption = false` in `Info.plist` for TestFlight / App Store Connect validation.

### Fixed
- Cleared stale pairing deep-link URIs on interactive sheet dismissal and consolidated modal sheets into a single `ActiveSheet` enum.

## [v0.1.0] - 2026-12-31

### Added
- Initial open-source release (Apache-2.0) of the Go host SSH agent (`pocket-signer`), headless phone simulator (`pocket-signer-sim`), static C bridge (`mobile/cbridge` → `PocketSignerCore.xcframework`), and SwiftUI iOS/iPadOS app (`PocketSignerKit` + `PocketSignerApp`).
- Hardware Apple Secure Enclave signing on iOS 26+ for OpenSSH 10.7 post-quantum hybrid `ssh-mldsa87-p384` and NIST P-384 (`ecdsa-sha2-nistp384`), alongside device-only biometric Keychain support for NIST P-521 and OpenSSH 10.6 `ssh-mldsa44-ed25519`.
- End-to-end encrypted, mutually authenticated `tailcat` (WireGuard/Noise) pairing and signing transport with single-use QR pairing and optional payload-free wake-up push (`none`, `ntfy`, direct APNs `.p8`, webhook).
- Phone-side raw payload inspection (`ssh_userauth`, `ssh_sig`, `ssh_certificate`, `unknown_raw`) separating phone-verified payload details from untrusted host hints.
- Short-lived daily OpenSSH user certificate minting (`pocket-signer cert mint --load-agent`).
- Local expiring, backup-excluded approval history, key renaming/deletion, and modular-lattice App Icon.
- `pocket-signer version` / `--version`, `SECURITY.md`, SPDX license header checker, and GitHub Actions CI.

[Unreleased]: https://github.com/transpire-dev/pocket-signer/compare/v0.1.2...HEAD
[v0.1.2]: https://github.com/transpire-dev/pocket-signer/compare/v0.1.1...v0.1.2
[v0.1.1]: https://github.com/transpire-dev/pocket-signer/compare/v0.1.0...v0.1.1
[v0.1.0]: https://github.com/transpire-dev/pocket-signer/releases/tag/v0.1.0
