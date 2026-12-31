# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Use GitHub's private vulnerability reporting for this repository:

- <https://github.com/transpire-dev/pocket-signer/security/advisories/new>

Include as much detail as you can: affected component (host CLI/agent, protocol, payload inspector, iOS app/vault, or C bridge), reproduction steps or proof-of-concept input, and impact.

## Scope

Security reports are especially welcome for:

- Cryptographic signing, key generation, certificate minting, or signature verification bugs (`internal/crypto`, `internal/cert`, `KeychainVault.swift`).
- Payload parsing mismatches, ambiguity, or bypasses in the phone-side payload inspector (`internal/inspect`).
- Pairing, authentication, authorization, replay, or revocation bypasses in `tailcat` framing and protocol handling (`internal/protocol`, `internal/agent`, `internal/signer`, `internal/transport`).
- Private key exposure, missing zeroization, iCloud/backup leakage, or biometric bypasses in the iOS app (`ios/Packages/PocketSignerKit`, `ios/PocketSignerApp`, `mobile/cbridge`).
- File/socket permission weaknesses on macOS or Linux hosts (`internal/state`, `internal/push`, `cmd/pocket-signer`).

## Known Threat-Model Boundaries

See the [Security Model](README.md#security-model) section of `README.md` for documented design trade-offs, including:

- Compatibility keys stored in device-only biometric Keychain (`ecdsa-sha2-nistp521`, `ssh-mldsa44-ed25519`, or fallback hardware) exist briefly in app memory during signing and are zeroed immediately afterward; a full iOS kernel compromise or jailbroken device is outside the threat model for software-backed keys.
- Public Tailscale DERP relays cannot read WireGuard-encrypted signing traffic, though relay operators can observe connection timing and endpoint IP addresses unless you configure your own DERP map via `--derp-map-url`.
- Push notification providers (APNs, `ntfy`, or webhooks) receive wake-up timing metadata and an opaque `request_id` when enabled; push is optional and off by default.
