# pocket-signer

An iPhone-backed SSH and short-lived certificate signer for post-quantum hybrid
(`ssh-mldsa87-p384`, `ssh-mldsa44-ed25519`) and NIST (`ecdsa-sha2-nistp384`,
`ecdsa-sha2-nistp521`) keys, using Face ID, Apple Secure Enclave / device-only
iOS Keychain storage, and `tailcat`.

## Repo map

- `cmd/pocket-signer/` — host CLI and local SSH agent (`agent`, `pair`, `keys`,
  `status`, `cert`, `devices`, `push`, `version`).
- `cmd/pocket-signer-sim/` — headless phone simulator for local dry-runs and
  end-to-end testing.
- `internal/` — Go core packages:
  - `agent` — Unix-socket SSH agent, public-key cache, in-RAM daily cert store.
  - `cert` — OpenSSH user certificate minting and verification.
  - `crypto` — key formats, signatures, and OpenSSH wire encoding.
  - `inspect` — phone-side raw `to_sign` payload parser (`ssh.go`) and
    compiled-in inspection extension registry (`inspect.go`, `ext_allmyram.go`).
  - `protocol`, `transport`, `signer` — mutually authenticated `tailcat`
    WireGuard transport and signing RPCs.
  - `push` — optional payload-free wake-up drivers (`none`, `ntfy`, direct APNs
    `.p8`, HTTPS webhook).
  - `state` — host config and paired-device state under `~/.config/pocket-signer`.
- `mobile/` & `mobile/cbridge/` — Go mobile bridge and static C-archive ABI
  compiled into `build/PocketSignerCore.xcframework` (`./scripts/build-xcframework.sh`).
- `ios/Packages/PocketSignerKit/` — pure Swift 6 package (testable on macOS
  with `swift test`): Codable wire models, URI parser, Secure Enclave &
  device-only Keychain vault (`KeychainVault.swift`), and `AppState`.
- `ios/PocketSignerApp/` — SwiftUI iOS/iPadOS app (`Approve`, `Keys`, `Macs`,
  `Settings`), `XCFrameworkBridge.swift`, QR scanner, and `AppIcon.icon`.
- `deploy/release/` — Linux `rcodesign` macOS signing/notarization and Homebrew
  tap update scripts (tested by `./deploy/release/test_release_scripts.sh`).
- `docs/` — Zensical documentation site (`zensical.toml`, `.readthedocs.yaml`).
- `scripts/` — build, SPDX header, CI change-detection, and docs verification
  scripts.

## Which docs to read

The documentation has two halves following [Diátaxis](https://diataxis.fr):

- **Using Pocket Signer** (installing, pairing, SSH/Git, short-lived certs,
  push, recovery): start at [docs/index.md](docs/index.md). Nothing under
  `docs/development/` is needed.
- **Developing Pocket Signer** (Go/Swift builds, simulator, inspection
  extensions, docs, releases): start under `docs/development/` (see
  [docs/development/reference/writing-the-docs.md](docs/development/reference/writing-the-docs.md)).

`docs/superpowers/` and `docs/design.md` are a dated archive: why something was
decided on its date, not how Pocket Signer works today.

## Core invariants

1. **Private keys stay off the host:** long-lived SSH private keys live only on
   the iPhone. On iOS 26+ hardware supporting Secure Enclave ML-DSA-87 and
   P-384, private keys never enter Go or Swift RAM; compatibility keys use
   device-only biometric Keychain (`ThisDeviceOnly` + `biometryCurrentSet`,
   never `kSecAttrSynchronizable`) and are zeroed immediately after signing.
2. **The phone verifies raw bytes itself:** `internal/inspect` parses raw
   `to_sign` bytes strictly, rejects trailing bytes, fails closed to
   `unknown_raw` with `HighRisk: true`, and keeps host `client_hint` strings
   visually separated as unverified.
3. **Push carries zero sensitive payload:** wake-up notifications are optional
   and carry only an opaque `request_id` deep link — never challenges,
   hostnames, keys, or signatures.
4. **Test against real binaries:** Go crypto/agent tests exercise real
   `ssh-keygen` / OpenSSH wire formats; do not mock away real logic.

## Verification

- Go checks: `go vet ./...`, `go test -race ./...`,
  `go test -tags cbridge -race ./mobile/cbridge`
- Swift package tests (macOS): `cd ios/Packages/PocketSignerKit && swift test`
- License headers & scripts: `./scripts/check-license-headers.sh`,
  `./scripts/test-detect-ios-changes.sh`,
  `./deploy/release/test_release_scripts.sh`
- Docs build & checks:
  ```bash
  uv run --python 3.14 --with-requirements docs/requirements.txt python -m zensical build --clean --strict
  python3 -m unittest scripts/test_check_docs.py -v
  python3 scripts/check-docs.py
  ```

## Agent workflow rules

- **Documentation:** invoke `.agents/skills/writing-docs/SKILL.md` before
  writing or editing docs or READMEs. Never edit dated archive records under
  `docs/superpowers/specs/` or `docs/design.md` to match new code.
- **Commit messages:** invoke `.agents/skills/commit-messages/SKILL.md`
  (`subsystem: imperative summary`, never Conventional Commits).
- **SPDX headers:** run `./scripts/check-license-headers.sh` after adding or
  editing source, script, YAML, plist, or SVG files.
