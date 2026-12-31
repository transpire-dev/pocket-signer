# Pocket Signer — v1 Design Specification

Date: 2026-12-30
Status: Approved for overnight v1 build (WIP branch `wip/v1-implementation`)
Source notes: [docs/design.md](../../design.md)

## 1. Intent and Why

Following the December 30, 2026 USG Follow-Up Joint Statement on Post-Quantum Cryptography, prime-field curves other than **P-384** and **P-521** (including **P-256** and **Ed25519**) are flagged for accelerated phase-out in favor of **ML-KEM / ML-DSA** (or approved hybrids). OpenSSH 10.6p2 ships **`ssh-mldsa44-ed25519`** and **`ssh-mldsa44-ed25519-cert`** enabled by default.

Keeping long-lived P-384, P-521, or ML-DSA private keys on a developer Mac's disk or RAM exposes them to everyday user-space threats (compromised dependencies, build scripts, agents, stray backups). Hardware tokens like a YubiKey 5C handle P-384 PIV, but repeated PIN prompts hurt daily ergonomics and current PIV hardware does not support `ssh-mldsa44-ed25519`.

**Pocket Signer** uses an iPhone as an isolated biometric signing device:
- Private keys live **only on the iPhone** in device-only iOS Keychain items (`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + `biometryCurrentSet`), excluded from iCloud Keychain and device backups.
- The Mac runs a local Unix-socket SSH agent (`pocket-signer agent`) that caches only public keys (plus optional ephemeral short-lived certificates) and communicates with the iPhone over **`tailcat`** (Tailscale's open-source, control-plane-free userspace WireGuard + DERP library — no Tailscale account or cloud relay required).
- Before Face ID unlocks a key, the iPhone's own Go core parses the **raw `toSign` bytes** and renders a verified human-readable summary of *what* is being signed, so even a compromised Mac cannot spoof the approval prompt.

### Prior Art and Gap (Verified Late 2026)

Existing iPhone-to-Mac remote SSH agents include `leros1337/silo` (Cloudflare Workers relay + APNs; SE P-256/ML-DSA-87 + software P-384/P-521; no OpenSSH hybrid `ssh-mldsa44-ed25519`), `hugowetterberg/ladulas` (direct-IP pairing, no verified P-384/ML-DSA), and `CryptexIndustries/vault-web` (hosted/self-hosted relay). None combine:
1. Control-plane-free **`tailcat`** transport (no cloud relay account or Tailscale login required),
2. OpenSSH 10.6 hybrid **`ssh-mldsa44-ed25519`** + **P-384** + **P-521** keys, and
3. First-class support for both **standard OpenSSH short-lived user certs** and **`allmyram`** owner signing (`day-key` certs, approvals, revocations, sink records) on one unified SSH-agent protocol.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals (v1)
1. **Algorithms from day one:** Generate, store, advertise, sign, and verify:
   - `ecdsa-sha2-nistp384` (NIST P-384, RFC 5656)
   - `ecdsa-sha2-nistp521` (NIST P-521, RFC 5656)
   - `ssh-mldsa44-ed25519` (OpenSSH 10.6p2 hybrid ML-DSA-44 + Ed25519, verified wire-compatible with local OpenSSH 10.6p2 `ssh-keygen`, `ssh-add`, and `ssh`)
2. **Dual workflow on one protocol (user-selectable):**
   - **Pull-based short-lived daily certs (default, zero push, zero third-party metadata):**
     - Standard OpenSSH user certificates (`ecdsa-sha2-nistp384-cert-v01@openssh.com`, `ecdsa-sha2-nistp521-cert-v01@openssh.com`, `ssh-mldsa44-ed25519-cert`, `ssh-ed25519-cert-v01@openssh.com`) usable with `sshd` `TrustedUserCAKeys`, git signing, and standard SSH agents.
     - `allmyram` daily cert and owner trust signing (`allmyram day key` `ssh.Certificate`, plus verified phone-side inspection of `allmyram-client-key-v1\0`, `allmyram-revoke-v1\0`, and `allmyram-sink-record-v1\0` blobs signed through `SSH_AUTH_SOCK`).
   - **Per-connection SSH / git signing:** `SSH_AUTH_SOCK` dispatches signing requests over `tailcat`, with pluggable wake-up push (`none`, `ntfy`, direct APNs `.p8`, or generic webhook).
3. **Untrusted-Mac payload inspection on the phone:** The phone parses the raw bytes to be signed itself and displays verified details for all 7 payload types before Face ID runs.
4. **QR-code pairing and multi-device / key revocation ("one key is no key"):** Pair one or more phones via terminal QR code; revoke a lost phone cleanly (`pocket-signer devices revoke <id>`), removing both its `tailcat` `AllowedClients` authorization and its cached SSH public keys; document independent backup key enrollment (YubiKey 5C PIV P-384 or second iPhone).
5. **iOS app + Go bridge:** Compile the Go mobile core into an `.xcframework` (`gomobile bind` if cleanly supported on Go 1.27.5 + Xcode 27.3 + `tailcat`, falling back to `go build -buildmode=c-archive` + thin C/Swift wrapper) and build a clean SwiftUI iOS app (Keychain device-only biometric storage, Face ID prompt, QR scanner, pending request approval UI, key management, paired Macs list, APNs device token display) generated with `xcodegen`.
6. **Headless phone simulator (`pocket-signer-sim`):** Shares the exact same Go `internal/signer` engine as the iOS app so end-to-end automated tests exercise real `tailcat`, real OpenSSH 10.6p2 binaries, and real `allmyram` payloads without needing a physical iPhone.

### Non-Goals (v1)
- Operating a hosted push relay server (users choose `none`, `ntfy`, own APNs `.p8`, or custom webhook URL in v1).
- Airgapped QR-only signing round-trip (QR is used for pairing in v1; QR-only signing transport is v2).
- `ssh-mldsa87-p384` (OpenSSH 10.7) until local OpenSSH supports empirical wire verification.
- iOS 26+ `SecureEnclave.MLDSA65`/`MLDSA87` hardware backend (future optional backend; v1 uses device-only Keychain for uniform P-384 / P-521 / `ssh-mldsa44-ed25519` support).
- Modifying `~/Programing/allmyram` (this repo stays self-contained; docs describe how `allmyram` points `owner_agent_socket` at `pocket-signer`).

### Anti-Goals
- Private key material ever touching Mac disk, Mac RAM, iCloud Keychain, iOS backups, or logs.
- Push notifications carrying challenges, hostnames, keys, or signatures (wake-up ping + opaque request ID only).
- Logging full `tailcat` addresses, preshared keys, or node keys (all redacted; `TS_DEBUG_ADDR` refused).
- Running the signing `tailcat` listener with an empty `AllowedClients` list (which `tailcat` treats as open to everyone).

## 3. Approaches Considered

### Go-to-iOS Bridge
1. **Try `gomobile bind` first, fall back cleanly to `go build -buildmode=c-archive` `.xcframework` (chosen):**
   - Both compile the exact same Go packages (`internal/crypto`, `internal/inspect`, `internal/protocol`, `internal/transport`, `internal/signer`) into `PocketSignerCore.xcframework` with `-tags ts_omit_ssh,ts_omit_dbus,ts_omit_c2n`.
   - `gomobile bind` generates Objective-C/Swift bindings automatically if compatible with Go 1.27.5 + Xcode 27.3 + `tailcat`.
   - If `gomobile` fails to install or bind cleanly on Go 1.27.5 / Xcode 27.3, `c-archive` (`ios/arm64` + `ios-simulator/arm64` combined with `xcodebuild -create-xcframework`) requires zero third-party bind tooling, gives deterministic C ABI (`~6` JSON/bytes functions), and supports explicit buffer wiping.
   - Decision: test `gomobile bind` during the iOS bridge task; keep the Swift `PocketSignerKit` bridge protocol identical regardless of which backend produces the `.xcframework`.
2. **Pure Swift iOS implementation (rejected):** Would require re-implementing `tailcat` (userspace WireGuard + DERP + disco), OpenSSH payload parsing, and `ssh-mldsa44-ed25519` in Swift, causing severe duplication and protocol drift.

### Transport Direction
- **Mac = `tailcat.Server`, iPhone = `tailcat.Client` (chosen):** iOS aggressively suspends background apps, whereas the Mac SSH agent runs continuously while the user works. Having the iPhone dial outbound to the Mac's `tailcat` address on app foreground (or push tap) eliminates iOS background networking issues and naturally supports one iPhone paired with multiple Macs.

## 4. Global Constraints

- **Go toolchain:** Go 1.27.5 (`crypto/mldsa` in stdlib), `module pocketsigner.org`.
- **Core Go dependencies:** `github.com/tailscale/tailcat v0.7.0`, `golang.org/x/crypto v0.59.0`, `tailscale.com` (pinned via `tailcat`), `rsc.io/qr` or `github.com/mdp/qrterminal/v3` (or minimal pure-Go QR encoder) for terminal QR rendering.
- **iOS build tags for `tailcat`:** `-tags ts_omit_ssh,ts_omit_dbus,ts_omit_c2n`.
- **Xcode / iOS:** Xcode 27.3 (`iphoneos27.3`, `iphonesimulator27.3`), `xcodegen`. No personal `DEVELOPMENT_TEAM` hardcoded in committed files (override via git-ignored `ios/Local.xcconfig`).
- **Exact OpenSSH 10.6p2 `ssh-mldsa44-ed25519` wire format (empirically verified against local `OpenSSH_10.6p2`):**
  - Public key blob (1,371 bytes): `string("ssh-mldsa44-ed25519") || string(mldsa44_pk[1312] || ed25519_pk[32])` (raw concatenation inside inner string, no nested length prefixes).
  - Private key seed envelope: 64 bytes (`mldsa44_seed[0:32] || ed25519_seed[32:64]`).
  - Domain-separated message representative:
    - `Prefix = "CompositeAlgorithmSignatures2025"` (32 bytes)
    - `Label  = "COMPSIG-MLDSA44-Ed25519-SHA512"` (30 bytes)
    - `M'     = Prefix || Label || 0x00 || SHA512(M)`
  - Signing:
    - ML-DSA-44 half: `mldsaKey.Sign(rand.Reader, mPrime, &mldsa.Options{Context: "COMPSIG-MLDSA44-Ed25519-SHA512"})` (2,420 bytes)
    - Ed25519 half: `ed25519.Sign(edPriv, mPrime)` (64 bytes)
  - Signature blob (2,511 bytes): `string("ssh-mldsa44-ed25519") || string(mldsa44_sig[2420] || ed25519_sig[64])`.
  - Certificate blob (`ssh-mldsa44-ed25519-cert`): standard OpenSSH cert fields with `string("ssh-mldsa44-ed25519-cert")`, `string(nonce)`, `string(composite_pubkey[1344])`, `uint64(serial)`, `uint32(cert_type)`, `string(key_id)`, `string(valid_principals)`, `uint64(valid_after)`, `uint64(valid_before)`, `string(critical_options)`, `string(extensions)`, `string(reserved)`, `string(signature_key)`, `string(signature)`.
- **Exact `allmyram` domain tags and inner wire encodings (verified from `allmyram/internal/trust/signed.go` and `daykey.go`):**
  - Approval: `"allmyram-client-key-v1\x00"` + `ssh.Marshal(struct{ Owner, Key []byte }{owner.Marshal(), key.Marshal()})` where `Owner` and `Key` are OpenSSH wire public key blobs (`ssh.PublicKey.Marshal()`).
  - Revocation: `"allmyram-revoke-v1\x00"` + `ssh.Marshal(struct{ Owner, Key []byte }{owner.Marshal(), key.Marshal()})` where `Owner` and `Key` are OpenSSH wire public key blobs.
  - Sink record: `"allmyram-sink-record-v1\x00"` + `ssh.Marshal(struct{ Owner []byte; Signed uint64; NodeKey []byte }{owner.Marshal(), uint64(signed.Unix()), nodeKeyBytes})` where `Owner` is an OpenSSH wire public key blob, `Signed` is whole-second Unix UTC timestamp, and `NodeKey` is either 32 raw `key.NodePublic.Raw32()` bytes or an empty slice (`len == 0`) meaning `"none (clear sink)"`.
  - Day-key cert: standard `ssh.Certificate` (`UserCert`, `KeyId: "allmyram day key"`, `ValidPrincipals: ["day-key"]`, `ValidAfter: now - 5m`, `ValidBefore: now + 24h`, subject key `ssh-ed25519`).
  - **Unmodified `allmyram` compatibility note (Builder Ruling):** Unmodified `allmyram`'s `CheckOwnerKeyType` currently permits only `ecdsa-sha2-nistp256` and `ssh-ed25519`. `pocket-signer cert mint --allmyram` allows any supported Pocket Signer CA key (`ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `ssh-mldsa44-ed25519`) to certify the Ed25519 `day-key` and prints a clear note in CLI help/docs about relaxing `CheckOwnerKeyType` in `allmyram`. `internal/inspect` parses `Owner` and `Key` using `internal/crypto.ParsePublicKey`, supporting both legacy P-256/Ed25519 keys and P-384/P-521/`ssh-mldsa44-ed25519`.
- **DERP relay transparency & custom DERP (Builder Ruling):** Default `tailcat` uses Tailscale's public DERP relays (`tailcat.dev/derpmap.json`) with no account or `pocket-signer` server required. Docs and the iOS Security Model note MUST state honestly that while DERP cannot decrypt WireGuard traffic, the DERP operator observes IP addresses and connection timing during NAT hole-punching or relayed connections. Optional `derp_map_url` in Mac config allows self-hosted `derper` use.
- **Push scoping, `ntfy`, and iOS entitlements (Builder Rulings):**
  - Shared APNs `.p8` credentials (`team_id`, `key_id`, `key_path`, `bundle_id`, `sandbox`) live in Mac `config.json`; per-device push target (`push_mode`: `none` | `ntfy` | `apns` | `webhook`, `ntfy_url`, `webhook_url`, `webhook_token`, `apns_device_token`) lives on each device record in `devices.json`. Signing requests wake **only** the paired device that owns the requested key.
  - `pair_request` and `sync_keys` include an optional `apns_device_token` field so iOS devices with Push enabled sync tokens automatically (manual CLI override via `pocket-signer devices set-push` is also supported).
  - For `ntfy`, users use the existing official `ntfy` iOS app; `NtfyNotifier` sets the `Click: pocketsigner://approve?req=<id>` header, and `PocketSignerApp` handles the `pocketsigner://` URL scheme without embedding an `ntfy` client.
  - `ios/project.yml` does NOT hardcode `aps-environment` in the default target entitlements so free personal Apple Developer teams and `iphonesimulator` build cleanly out of the box. An optional `ios/PocketSignerApp/PocketSignerPush.entitlements` + `Local.xcconfig` guide documents enabling direct APNs for paid developer teams. `PocketSignerApp` gracefully handles unavailable APNs tokens on simulator or unentitled builds.
- **Keychain & memory hygiene:**
  - iOS Keychain items MUST set `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and `SecAccessControlCreateFlags.biometryCurrentSet` (and NEVER set `kSecAttrSynchronizable`).
  - Go signing routines MUST copy raw key bytes into a mutable slice and `clear(buf)` in `defer` immediately after signing.
  - All state/key files on Mac MUST be created atomically with mode `0600` inside a `0700` directory; refusing to load any secret file whose group/other permission bits are non-zero.
  - `TS_DEBUG_ADDR` MUST be refused on startup; `tailcat` addresses, `nodekey:*`, `discokey:*`, and `psk:*` MUST be redacted in all logs.

## 5. Architecture and Component Specifications

```mermaid
flowchart LR
    CLI["ssh / git / allmyram / pocket-signer cert"] -->|"SSH_AUTH_SOCK (0600)"| Agent["Mac: pocket-signer agent"]
    Control["pocket-signer pair / status / devices"] -->|"control.sock (0600)"| Agent
    Agent -.->|"cached pubkeys + ephemeral daily certs"| Store["~/.config/pocket-signer (0700/0600)"]
    Agent -->|"optional dumb wake-up ping"| Push["Push: none / ntfy / APNs .p8 / webhook"]
    Phone["iPhone SwiftUI + Go Core\n(or pocket-signer-sim)"] -->|"tailcat WireGuard + DERP\n(Mac=Server, Phone=Client)"| Agent
    Phone -->|"Face ID (LAContext)"| KC["iOS Keychain (device-only)"]
```

### 5.1 Package Layout

```text
pocket-signer/
├── go.mod
├── cmd/
│   ├── pocket-signer/       # Unified Mac CLI + daemon (agent, pair, cert, devices, status, push)
│   └── pocket-signer-sim/   # Headless Go phone simulator (uses internal/signer directly)
├── internal/
│   ├── crypto/              # P-384, P-521, ssh-mldsa44-ed25519 keys, certs, signing, zeroization
│   ├── inspect/             # Untrusted-Mac raw toSign decoder (all 7 payload formats)
│   ├── protocol/            # Length-prefixed JSON wire protocol (v1) over net.Conn
│   ├── transport/           # tailcat Server/Client wrapper, redaction, pairing listener, net interfaces
│   ├── state/               # Atomic 0600 Mac state: config, paired devices, server key, daily certs
│   ├── push/                # Pluggable wake-up notifiers: none, ntfy, direct APNs .p8, webhook
│   ├── agent/               # SSH agent (REQUEST_IDENTITIES, SIGN_REQUEST), broker, control IPC
│   ├── cert/                # Short-lived OpenSSH & allmyram daily cert minting + verification
│   └── signer/              # Phone-side engine: pairing, polling, inspection, KeyVault, signing
├── mobile/                  # iOS XCFramework bridge (gomobile or c-archive) + build script
├── ios/
│   ├── project.yml          # XcodeGen project definition
│   ├── Packages/PocketSignerKit/  # Swift Package (macOS-testable logic, models, Keychain/QR/bridge)
│   └── PocketSignerApp/     # SwiftUI iOS app (Keychain + Face ID + QR scanner + approval UI)
└── docs/
    ├── design.md
    └── superpowers/
```

### 5.2 Wire Protocol (`internal/protocol`)

Transport framing over a `tailcat` TCP stream (port `7744` for signing, port `7745` for temporary pairing):
- Each frame is `uint32 big-endian length` + UTF-8 JSON payload, strictly bounded to `MaxFrameBytes = 1 << 20` (1 MiB).
- Every message carries `"v": 1` and `"type": "<message_type>"`.

Message types:
1. **`pair_request` / `pair_response`** (only accepted during an active `pocket-signer pair` session on a short-lived pairing listener or gated pairing handler):
   - Request: `token` (32-byte base64url one-time secret from QR), `device_name`, `device_id`, `keys` (`[]PublicKeyInfo`: `id`, `label`, `algorithm`, `public_key_blob` base64, `fingerprint`).
   - Mac verifies `token` in constant time, captures the peer's `tailcat` `NodePublic` from the connection, adds the device to `devices.json` and `AllowedClients` on the main signing listener, and returns `pair_response` (`mac_id`, `mac_name`, `signing_addr` = persistent `tailcat` address of the Mac agent).
   - Security invariant: The pairing listener NEVER serves `poll_pending` or `submit_decision`, shuts down automatically after one successful pairing or timeout (default 120s), and the main signing listener NEVER accepts `pair_request` from unauthenticated peers.
2. **`sync_keys` / `sync_keys_ack`** (authenticated peer only):
   - Phone pushes its current list of public keys (`[]PublicKeyInfo`) so the Mac updates its local cache when new keys are created or deleted on the phone.
3. **`poll_pending` / `poll_pending_response`** (authenticated peer only):
   - Phone requests pending signing requests belonging to keys owned by its `NodePublic` (or optionally long-polls up to `wait_seconds`, max 30s).
   - Response returns `[]SignChallenge`: `request_id`, `key_fingerprint`, `algorithm`, `flags` (SSH agent sign flags), `to_sign` (raw bytes base64), `created_at`, `expires_at`, `client_hint` (untrusted advisory string such as process/command name — UI MUST visually separate untrusted hints from phone-verified decoded payload fields).
4. **`submit_decision` / `submit_decision_response`** (authenticated peer only):
   - Request: `request_id`, `approved` (bool), `reject_reason` (optional string), `signature_format` (string), `signature_blob` (base64 raw SSH signature blob).
   - Mac validates that `request_id` is still pending and belongs to the calling peer's `NodePublic`, verifies the signature cryptographically against the cached public key (if approved), and wakes the waiting `SIGN_REQUEST`.

### 5.3 Phone-Side Raw Payload Inspector (`internal/inspect`)

Given `toSign []byte`, `keyAlgo string`, `keyFingerprint string`, `flags uint32`:
1. **`allmyram-client-key-v1\x00`** → Kind `allmyram_approval`: parses `Owner` and `Key` public keys, displays owner fingerprint, approved client key type & fingerprint.
2. **`allmyram-revoke-v1\x00`** → Kind `allmyram_revocation`: parses `Owner` and `Key`, displays high-visibility warning + revoked client key fingerprint.
3. **`allmyram-sink-record-v1\x00`** → Kind `allmyram_sink_record`: parses `Owner`, `Signed` UTC timestamp, and `NodeKey` (or `"none (clear sink)"`).
4. **`SSHSIG`** (6-byte magic `"SSHSIG"` followed by SSH wire strings `namespace`, `reserved`, `hash_algorithm`, `H(message)`) → Kind `ssh_sig`: displays namespace (highlighting `"git"`), hash algorithm, and hex digest.
5. **OpenSSH Certificate bytes-for-signing** (starts with a known cert algorithm string: `ecdsa-sha2-nistp256-cert-v01@openssh.com`, `ecdsa-sha2-nistp384-cert-v01@openssh.com`, `ecdsa-sha2-nistp521-cert-v01@openssh.com`, `ssh-ed25519-cert-v01@openssh.com`, `ssh-rsa-cert-v01@openssh.com`, `ssh-mldsa44-ed25519-cert`, `ssh-mldsa-44-cert-v01@golang.org`, etc., followed by valid cert fields ending at `signature_key` with zero trailing bytes!) → Kind `ssh_certificate`: displays cert type (`User` / `Host`), Key ID (highlighting `"allmyram day key"` when matched), principals, exact validity start/end timestamps + duration, subject key type & fingerprint, critical options, and extensions.
6. **SSH UserAuth request** (RFC 4252: `string(session_id) || byte(50) || string(username) || string("ssh-connection") || string("publickey") || byte(1) || string(algo) || string(pubkey_blob)` with zero trailing bytes) → Kind `ssh_userauth`: displays username, algorithm, key fingerprint, and session ID hash.
7. **Fallback** → Kind `unknown_raw`: sets `HighRisk = true`, displays explicit warning `"Unrecognized signing payload — verify before approving"`, byte length, and SHA-256 hex digest.

### 5.4 Mac SSH Agent & Short-Lived Daily Certs (`internal/agent`, `internal/cert`)

- `pocket-signer agent` listens on:
  - SSH agent Unix socket (default `~/.config/pocket-signer/agent.sock`, mode `0600`)
  - Local control Unix socket (default `~/.config/pocket-signer/control.sock`, mode `0600`)
  - `tailcat` signing listener on port `7744` (started whenever at least 1 non-revoked device is enrolled; dynamically updates `AllowedClients` when pairing adds a device or revoking removes one; if all devices are revoked, stops the `tailcat` listener so `AllowedClients` is never empty!).
- **Ephemeral short-lived certs in the agent:**
  - `pocket-signer cert mint` (standard OpenSSH user cert) generates an ephemeral key pair (default `ecdsa-sha2-nistp384`, configurable `--type p384|p521|mldsa44-ed25519|ed25519`, `--principals`, `--key-id`, `--valid-for 12h`), constructs the unsigned certificate, requests a signature from the phone via `pocket-signer-agent`, verifies the signature, writes `<out>` (`0600`) + `<out>-cert.pub` (`0644`), and optionally registers the ephemeral key+cert in the running agent's in-memory ephemeral store (auto-evicted at `ValidBefore`!).
  - `pocket-signer cert mint --allmyram` generates an Ed25519 `day-key` and mints the exact `allmyram day key` certificate (`KeyId: "allmyram day key"`, `ValidPrincipals: ["day-key"]`, `ValidAfter: now - 5m`, `ValidBefore: now + 24h`) to `--dir` (default `~/.config/allmyram/` or explicit path), writing `day-key` (`0600`) and `day-key-cert.pub` (`0644`).
- **Signing timeout & error behavior:**
  - Default sign timeout: 90 seconds (configurable).
  - If the phone rejects, times out, or is unreachable, the agent returns standard `SSH_AGENT_FAILURE` and logs a clear diagnostic (including whether push was configured/sent).

### 5.5 Pairing URI Format

`pocketsigner://pair?v=1&addr=<tailcat_pair_addr>&token=<base64url_32bytes>&name=<url_encoded_mac_name>`
- Rendered as a compact terminal QR code + copyable URI by `pocket-signer pair`.
- Single-use token expires after `--timeout` (default 2m) or immediately upon first successful pairing.

### 5.6 iOS App (`ios/`)

- **`PocketSignerKit` (Swift Package, macOS + iOS testable):**
  - `PairingURI.swift`: parses & validates `pocketsigner://pair?...`
  - `Models.swift`: Codable Swift mirrors of Go JSON structs (`KeyInfo`, `PairedMac`, `PendingRequest`, `DecodedPayload`, `PayloadField`, `DecisionRequest`)
  - `KeychainStore.swift`: `KeyVaultProtocol` + `IOSKeychainVault` (enforcing `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + `SecAccessControlCreateFlags.biometryCurrentSet`, zero iCloud sync, `LAContext` biometric prompt reason, explicit `Data` zeroization) + `InMemoryKeyVault` for unit tests
  - `CoreBridge.swift`: Swift wrapper over the compiled Go `.xcframework` (`PocketSignerCore`)
  - `AppState.swift`: Observable view model coordinating paired Macs, polling, approval/rejection, and key management
- **`PocketSignerApp` (SwiftUI iOS App, generated via `ios/project.yml` with `xcodegen`):**
  - Tabs: **Approve** (pending requests with verified decoded payload card, untrusted hint clearly labeled, risk banner for revocations/unknown payloads, Face ID Approve / Reject buttons), **Keys** (generate P-384 / P-521 / `ssh-mldsa44-ed25519` keys, copy OpenSSH public key, delete key), **Macs** (paired Macs list, QR scanner sheet using `AVFoundation`, unpair), **Settings** (workflow guide, APNs device token copy for direct `.p8` / relay setup, honest security model note).
  - Deep link handler for `pocketsigner://approve?req=<id>` (triggered when tapping an APNs or `ntfy` wake-up notification) to immediately foreground and poll paired Macs.

## 6. Verification Strategy

1. **Go unit tests (`go test -race ./...`):** Comprehensive TDD coverage of every package (`crypto`, `inspect`, `protocol`, `transport`, `state`, `push`, `agent`, `cert`, `signer`).
2. **Real OpenSSH 10.6p2 interoperability tests:**
   - Verify generated `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, and `ssh-mldsa44-ed25519` public keys, signatures, SSHSIG (`ssh-keygen -Y sign` + `-Y verify`), and OpenSSH certificates (`ssh-keygen -L -f`) directly against local `/opt/homebrew/bin/ssh-keygen` and `/opt/homebrew/bin/ssh-add` talking to our live Unix-socket `pocket-signer-agent`!
   - Verify `allmyram` exact wire payloads (`Approval`, `Revocation`, `SinkRecord`, `day-key` cert) sign through `pocket-signer-agent` and decode identically in `internal/inspect`.
3. **Real `tailcat` end-to-end test:** Launch real `pocket-signer agent` + `pocket-signer-sim` over real `tailcat` (or verify both in-memory transport AND real `tailcat` loopback/DERP test if network allows).
4. **Swift package unit tests (`swift test` in `ios/Packages/PocketSignerKit`):** Verify URI parsing, JSON contract round-trips, Keychain attribute enforcement, approval state machine, and error handling.
5. **iOS `.xcframework` & Xcode build:** Compile Go core for `iphoneos` + `iphonesimulator`, generate Xcode project via `xcodegen`, and compile `PocketSignerApp` cleanly with `xcodebuild -sdk iphonesimulator` (0 errors).
