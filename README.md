# pocket-signer

An iPhone-backed SSH and short-lived certificate signer for post-quantum hybrid (**ML-DSA-87 + P-384**, **ML-DSA-44 + Ed25519**) and **NIST P-384 / P-521** keys, using Face ID, Apple Secure Enclave / device-only iOS Keychain storage, and `tailcat` (WireGuard — no Tailscale account or app required).

Long-lived SSH private keys stay off your development machine (macOS or Linux) and live on your iPhone. Before unlocking a key, the iPhone parses the raw SSH signing payload itself and shows you a phone-verified breakdown of what you are signing.

> **New to SSH certificates or post-quantum keys?** You're in the right place — and it's totally fair if this feels like a lot right now. Pieces that barely moved for a decade (OpenSSH, Apple's Secure Enclave, post-quantum algorithms) are all shifting at once, and Pocket Signer is only a few days old. Good, secure access should be easy to understand and safe to use without wrestling with a long setup guide. Give us a week or two if you'd rather wait for smoother installers and defaults, or jump in with the [TestFlight](https://testflight.apple.com/join/WbGUXdmr) and [How to set up Pocket Signer](https://pocket-signer.readthedocs.io/en/latest/how-to/set-up-pocket-signer.html) if you don't mind early rough edges.

## Supported Algorithms

**`ssh-mldsa87-p384` (ML-DSA-87 + NIST P-384)** is the reason Pocket Signer exists: a **post-quantum hybrid** SSH key pairing classical elliptic-curve security (P-384) with quantum-resistant lattice cryptography (ML-DSA-87), stored directly inside Apple's Secure Enclave on iOS 26+. Use **NIST P-384** for GitHub and servers that do not yet run OpenSSH 10.7+.

| Algorithm | Wire Name | Role | iOS Private Key Storage | Signing Engine |
| :--- | :--- | :--- | :--- | :--- |
| **ML-DSA-87 + P-384** (OpenSSH 10.7) | `ssh-mldsa87-p384` | **★ Recommended (Post-Quantum Hybrid)** | **Secure Enclave** on iOS 26+ hardware (`SecureEnclave.MLDSA87` + SE P-384 when supported); falls back to `Keychain (Device-Only)` | Swift-native (private keys never enter Go) |
| **NIST P-384** | `ecdsa-sha2-nistp384` | Broad Compatibility (OpenSSH < 10.7 & GitHub) | **Secure Enclave** when supported; falls back to `Keychain (Device-Only)` | Swift-native (private keys never enter Go) |
| **NIST P-521** | `ecdsa-sha2-nistp521` | Compatibility | `Keychain (Device-Only)` (biometric) | Swift-native (`CryptoKit.P521`) |
| **ML-DSA-44 + Ed25519** (OpenSSH 10.6) | `ssh-mldsa44-ed25519` | Compatibility (OpenSSH 10.6) | `Keychain (Device-Only)` (biometric) | Go core (`ps_approve_with_key`, zeroed immediately after call) |

Every key in the iOS app displays a badge (**Secure Enclave** vs **Keychain (Device-Only)**) reflecting where its private key actually resides.

## Quickstart

1. **Install the iOS / iPadOS app** via [public TestFlight](https://testflight.apple.com/join/WbGUXdmr) (or [build from source](https://pocket-signer.readthedocs.io/en/latest/development/how-to/build-the-ios-app.html)), then create a key under **Keys → +**.
2. **Install the host CLI** via Homebrew on macOS or Linuxbrew (Linux tarballs and `go install` are in [How to set up Pocket Signer](https://pocket-signer.readthedocs.io/en/latest/how-to/set-up-pocket-signer.html)):

   ```bash
   brew install transpire-dev/tap/pocket-signer
   ```

3. **Start the background agent** and point SSH at `~/.config/pocket-signer/agent.sock`:

   ```bash
   brew services start pocket-signer
   export SSH_AUTH_SOCK=~/.config/pocket-signer/agent.sock
   ```

4. **Pair your iPhone or iPad** by scanning the terminal QR code in the app's **Macs** tab:

   ```bash
   pocket-signer pair --name "Work Laptop"
   ```

## Documentation

Read the full documentation at **[pocket-signer.readthedocs.io](https://pocket-signer.readthedocs.io/en/latest/)**:

- [How to set up Pocket Signer](https://pocket-signer.readthedocs.io/en/latest/how-to/set-up-pocket-signer.html) & [How to configure macOS](https://pocket-signer.readthedocs.io/en/latest/how-to/configure-macos.html)
- [How to use short-lived certificates](https://pocket-signer.readthedocs.io/en/latest/how-to/short-lived-certificates.html) & [How to sign Git commits](https://pocket-signer.readthedocs.io/en/latest/how-to/sign-git-commits.html)
- [How to set up wake-up notifications](https://pocket-signer.readthedocs.io/en/latest/how-to/wake-up-notifications.html) & [How to back up and recover keys](https://pocket-signer.readthedocs.io/en/latest/how-to/backup-and-recovery.html)
- [How to recover server access offline with a recovery CA](https://pocket-signer.readthedocs.io/en/latest/how-to/offline-recovery-ca.html)
- [Algorithms and compatibility](https://pocket-signer.readthedocs.io/en/latest/reference/algorithms.html) & [CLI and configuration](https://pocket-signer.readthedocs.io/en/latest/reference/cli.html)
- [How Pocket Signer works](https://pocket-signer.readthedocs.io/en/latest/explanation/how-pocket-signer-works.html) & [Security model](https://pocket-signer.readthedocs.io/en/latest/explanation/security-model.html)
- [Developing Pocket Signer](https://pocket-signer.readthedocs.io/en/latest/development/index.html) (iOS build, simulator, inspection extensions, releases)

Preview the documentation locally with Python 3.11+ and [Zensical](https://zensical.org/):

```bash
python -m pip install -r docs/requirements.txt
python -m zensical serve
```

See also [CHANGELOG.md](CHANGELOG.md) and [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
