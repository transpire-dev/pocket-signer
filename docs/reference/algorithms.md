# Algorithms and compatibility

Pocket Signer supports four SSH key algorithms. Every key generated in the iOS app displays its actual runtime storage badge (**Secure Enclave** or **Keychain (Device-Only)**).

## Supported algorithms

| Algorithm | Wire Name | Role | iOS Private Key Storage | Signing Engine |
| :--- | :--- | :--- | :--- | :--- |
| **ML-DSA-87 + P-384** | `ssh-mldsa87-p384` | **★ Recommended (Post-Quantum Hybrid)** | **Secure Enclave** on iOS 26+ hardware (`SecureEnclave.MLDSA87` + SE P-384 when supported); falls back to `Keychain (Device-Only)` | Swift-native (private keys never enter Go) |
| **NIST P-384** | `ecdsa-sha2-nistp384` | Broad Compatibility (OpenSSH < 10.7 & GitHub) | **Secure Enclave** when supported; falls back to `Keychain (Device-Only)` | Swift-native (private keys never enter Go) |
| **NIST P-521** | `ecdsa-sha2-nistp521` | Compatibility | `Keychain (Device-Only)` (biometric) | Swift-native (`CryptoKit.P521`) |
| **ML-DSA-44 + Ed25519** | `ssh-mldsa44-ed25519` | Compatibility (OpenSSH 10.6) | `Keychain (Device-Only)` (biometric) | Go core (`ps_approve_with_key`, zeroed immediately after call) |

## Compatibility matrix

| Wire Name | Minimum iOS | Host OpenSSH | Server OpenSSH | GitHub Auth & Signing |
| :--- | :--- | :--- | :--- | :--- |
| `ssh-mldsa87-p384` | iOS 26+ | OpenSSH 10.7+ (e.g. Homebrew `openssh` on macOS) | OpenSSH 10.7+ | Not yet supported (use `ecdsa-sha2-nistp384`) |
| `ecdsa-sha2-nistp384` | iOS 17+ | Any current OpenSSH (including stock macOS `/usr/bin/ssh`) | Any current OpenSSH (Debian, Ubuntu, RHEL, macOS) | Supported (Authentication Key & Signing Key) |
| `ecdsa-sha2-nistp521` | iOS 17+ | Any current OpenSSH | Any current OpenSSH | Supported (Authentication Key & Signing Key) |
| `ssh-mldsa44-ed25519` | iOS 17+ | OpenSSH 10.6+ (including macOS 26 stock `/usr/bin/ssh`) | OpenSSH 10.6+ | Not supported |

Check the OpenSSH version on your host and any remote server with:

```bash
ssh -V
ssh user@your-server 'ssh -V'
```

## Certificate subject key types (`cert mint --type`)

When minting an ephemeral OpenSSH user certificate with `pocket-signer cert mint`, the subject key algorithm is independent of the CA key algorithm, though the target server's `sshd` must support **both** the CA key algorithm and the subject key algorithm:

| `--type` value | OpenSSH subject algorithm | Notes |
| :--- | :--- | :--- |
| `p384` *(default)* | `ecdsa-sha2-nistp384` | Broad compatibility across OpenSSH servers |
| `p521` | `ecdsa-sha2-nistp521` | Compatibility |
| `ed25519` | `ssh-ed25519` | Compatibility |
| `mldsa87-p384` | `ssh-mldsa87-p384` | Post-quantum hybrid subject key (OpenSSH 10.7+) |
| `mldsa44-ed25519` | `ssh-mldsa44-ed25519` | Compatibility (OpenSSH 10.6+) |
