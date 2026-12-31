# iPhone-Backed P-384 / ML-DSA SSH Signer

Design notes from a late-night discussion following the December 30, 2026 USG Follow-Up Joint Statement on Post-Quantum Cryptography.

## Why build this

- The December 30, 2026 joint statement flags prime-field elliptic curves other than **P-384** and **P-521**—including **P-256** and **Ed25519**—for accelerated phase-out toward **ML-KEM / ML-DSA** (or approved hybrids).
- Apple's Secure Enclave on both macOS and iOS only exposes **P-256** through public APIs (`CryptoKit.SecureEnclave` / `kSecAttrTokenIDSecureEnclave`). Tools like Secretive cannot hold P-384, P-521, or ML-DSA keys.
- Moving long-lived private keys onto a dev Mac's disk or into RAM trades an undisclosed cryptographic risk for a concrete, actively exploited one (rogue dependencies, build scripts, agents, stray backups).
- Hardware tokens like a YubiKey 5C support P-384 in PIV, and tools like `yubikey-agent` v0.2.0 help, but repeated PIV PIN prompts are painful for daily workflows.
- **iOS is a pragmatic middle ground:** strictly sandboxed, code-signed, no arbitrary CLI/package execution, and Face ID unlock—while keeping private keys completely off the dev Mac.

## Architecture

```mermaid
flowchart LR
    SSH["SSH / git client"] -->|"Unix socket"| Agent["Mac SSH agent (Go)"]
    Agent -.->|"local cache"| Pub["Public key(s)"]
    Agent -->|"challenge over tailcat"| App["iPhone app (SwiftUI + Go via gomobile)"]
    App -->|"Face ID"| KC["iOS Keychain (device-only)"]
    KC -->|"unlock key bytes briefly"| App
    App -->|"readable summary + signature"| Agent
```

### Split between Go and Swift
- **Go core (compiled via `gomobile bind` into an `.xcframework`):**
  - `tailcat` transport and framing
  - Wire protocol (keep the `gomobile` boundary to simple `[]byte` / string / JSON payloads)
  - Signing logic for P-384, P-521, or `ssh-mldsa44-ed25519`
- **Thin SwiftUI shell:**
  - iOS Keychain storage and retrieval
  - Face ID prompt (`LocalAuthentication` / `LAContext`)
  - Human-readable approval screen showing *what* is being signed (host, user, cert validity window, key/request summary) before Face ID unlocks the key

### Mac SSH agent
- Listens on a Unix socket and implements only `REQUEST_IDENTITIES` and `SIGN_REQUEST`.
- Caches public keys locally so `ssh-add -l` and key negotiation never wake the phone.
- Calls out over `tailcat` only when a real signature is needed, with a short timeout and clear error if the phone is unreachable.

### Transport
- **Primary:** `tailcat` over Tailscale. As of Tailscale v1.106 (December 2026), direct tunnel data planes use hybrid **X25519 + ML-KEM-768** automatically.
- **Airgapped / fallback option:** QR code round-trip (Mac displays challenge/CSR as QR, phone scans and signs after Face ID, returns signed cert via QR or Universal Clipboard).
- The transport protects *integrity* of what gets signed, not secrecy of a private key—the signature itself is public.

## Key storage and honest security model

- Store private keys in the **iOS Keychain** as device-only items:
  - `WhenPasscodeSetThisDeviceOnly` + `BiometryCurrentSet`
  - Excluded from iCloud Keychain and device backups so key material never leaks off the phone
- **Stronger than a dev Mac:** blocks the entire class of everyday user-space key theft (malware, compromised dependencies, accidental backups).
- **Weaker than a true hardware enclave / YubiKey:** once Face ID unlocks the Keychain item, the private key bytes exist briefly in app memory during signing. A full device/kernel compromise could extract them.

## Second key ("one key is no key")

Use **two independent authorized keys**, not a copied backup of a single private key:

- **Primary:** iPhone signer key (daily ergonomics, Face ID).
- **Backup:** YubiKey 5C PIV P-384 key (or a second iOS device running the same app).
- **Trust model:** Authorize *both* public keys wherever you trust yourself (`authorized_keys`, `allmyram` owner allowlist, CA list).
- **Recovery:** If the phone is lost or dead, log in or sign directly with the YubiKey 5C (no dependence on `tailcat` or Tailscale) and revoke the phone's public key.

Only bother with an encrypted offline backup of a single private key if a root CA public key is genuinely hard to rotate across endpoints.

## Wake-up / push notification trade-offs

iOS suspends background apps aggressively, so remote wake-up requires **APNs**—and on iOS, *someone* has to know when you want to wake the app:

| Approach | Who sees timing metadata | Server required? | Best fit |
| :--- | :--- | :--- | :--- |
| **No push (open app / scan QR)** | Nobody | No | **Default**, especially for daily short-lived cert minting |
| **Direct APNs with own `.p8` key** | Apple only | No | Personal use or users who self-build with their own Apple Team ID |
| **Stateless push relay** | Relay operator + Apple | Yes (tiny, no DB) | Zero-config distributed App Store / TestFlight push |
| **`ntfy` (public or self-hosted)** | `ntfy.sh` APNs forwarder + Apple (unless self-built) | Not for you | Distributed app wanting zero operator-run relay |

- Never put challenges, hostnames, keys, or signatures in a push payload—only a dumb wake-up ping (and use a normal alert push, not silent push, since Face ID requires the app in the foreground).
- For a distributed app, you can never ship an APNs `.p8` key in the Mac client because it is scoped to your entire Developer Team ID.
- Automating Messages.app to iMessage yourself works in theory on macOS, but leaves thread clutter, requires Messages automation permission, and is a non-starter for privacy-sensitive users.

## Resolved design decisions

- **Workflow & push as explicit user options:** Rather than forcing one model, let the user choose between pull-based short-lived daily certs (zero push, zero metadata) and per-connection signing (with optional push: none, direct `.p8`, `ntfy`, or stateless relay). Keep the underlying `tailcat` request/response protocol identical for both modes.
- **Distribution & sustainability:** Open-source repository (auditable, self-buildable for free with a user's own Apple Team ID and `.p8` key), paired with a paid App Store build to cover signing and optional relay costs.

## Open questions before building

1. **Algorithms first:** Start with P-384 for broad compatibility, `ssh-mldsa44-ed25519` for internal/controlled targets (e.g., `allmyram`), or support both side-by-side from day one?
2. **Distribution scope for v1:** Keep it personal/self-built first (allowing direct `.p8` if desired), or design the pairing/transport cleanly for other users from the start?
3. **Non-Tailscale fallback:** Is requiring Tailscale/`tailcat` acceptable for v1, or should QR round-trip be included early?
4. **Key rotation & revocation UX:** How should enrolling a second device (or YubiKey) and revoking a lost phone look?
