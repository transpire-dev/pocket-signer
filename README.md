# pocket-signer

An iPhone-backed SSH and short-lived certificate signer for **P-384**, **P-521**, and **ML-DSA** keys (`ssh-mldsa44-ed25519`), using Face ID and device-only iOS Keychain storage over `tailcat`.

See [docs/design.md](docs/design.md) for the current architecture notes, security model, wake-up / push trade-offs, and open questions.

## Model

Open source (self-buildable for free, auditable Keychain and signing code), with a paid App Store build planned to cover Apple Developer signing and optional infrastructure.
