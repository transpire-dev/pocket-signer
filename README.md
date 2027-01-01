# pocket-signer

An iPhone-backed SSH and short-lived certificate signer for post-quantum hybrid (**ML-DSA-87 + P-384**, **ML-DSA-44 + Ed25519**) and **NIST P-384 / P-521** keys, using Face ID, Apple Secure Enclave / device-only iOS Keychain storage, and `tailcat`.

Long-lived SSH private keys stay off your development machine (macOS or Linux) and live on your iPhone. Before unlocking a key, the iPhone parses the raw SSH signing payload itself (`internal/inspect`) and shows you a phone-verified breakdown of what you are signing.

> **New to SSH certificates or post-quantum keys?** You're in the right place — and it's totally fair if this feels like a lot right now. Pieces that barely moved for a decade (OpenSSH, Apple's Secure Enclave, post-quantum algorithms) are all shifting at once, and Pocket Signer is only a few days old. Good, secure access should be easy to understand and safe to use without wrestling with a long setup guide. Give us a week or two if you'd rather wait for smoother installers and defaults, or jump in with the [TestFlight](https://testflight.apple.com/join/WbGUXdmr) and [macOS Setup Guide](docs/macos.md) if you don't mind early rough edges.

## Supported Algorithms

| Algorithm | Wire Name | Role | iOS Private Key Storage | Signing Engine |
| :--- | :--- | :--- | :--- | :--- |
| **ML-DSA-87 + P-384** (OpenSSH 10.7) | `ssh-mldsa87-p384` | **Primary (Post-Quantum Hybrid)** | **Secure Enclave** on iOS 26+ hardware (`SecureEnclave.MLDSA87` + SE P-384 when supported); falls back to `Keychain (Device-Only)` | Swift-native (private keys never enter Go) |
| **NIST P-384** | `ecdsa-sha2-nistp384` | **Primary (Broad OpenSSH)** | **Secure Enclave** when supported; falls back to `Keychain (Device-Only)` | Swift-native (private keys never enter Go) |
| **NIST P-521** | `ecdsa-sha2-nistp521` | Compatibility | `Keychain (Device-Only)` (biometric) | Swift-native (`CryptoKit.P521`) |
| **ML-DSA-44 + Ed25519** (OpenSSH 10.6) | `ssh-mldsa44-ed25519` | Compatibility | `Keychain (Device-Only)` (biometric) | Go core (`ps_approve_with_key`, zeroed immediately after call) |

Every key in the iOS app displays a badge (**Secure Enclave** vs **Keychain (Device-Only)**) reflecting where its private key actually resides.

## Quickstart

> **Using macOS?** See the complete [macOS Setup Guide](docs/macos.md) for TestFlight install, Homebrew & `brew services` background setup, `~/.ssh/config` wiring, Homebrew OpenSSH 10.7 (`ssh-mldsa87-p384`), and Git commit signing.

### 1. Install the iOS / iPadOS App

- **Public TestFlight (easiest, no Xcode required):** [Join TestFlight](https://testflight.apple.com/join/WbGUXdmr) on iPhone or iPad.
- **Or self-build from source** with your own Apple Developer Team ID (also required for direct `.p8` APNs push): see [ios/README.md](ios/README.md).

Open Pocket Signer, go to **Keys**, tap **+**, and generate a key (`ssh-mldsa87-p384` for OpenSSH 10.7+, or `ecdsa-sha2-nistp384` for broad compatibility with current servers).

### 2. Install or Build the Host CLI (macOS or Linux)

- **Homebrew (recommended on macOS and Linuxbrew):** Installs the signed & Apple-notarized macOS binary (or Linux tarball) from [`transpire-dev/homebrew-tap`](https://github.com/transpire-dev/homebrew-tap):

```bash
brew install transpire-dev/tap/pocket-signer
```

- **Prebuilt binaries (no Homebrew or Go required):** Download signed & Apple-notarized macOS (`darwin-arm64`, `darwin-amd64`) or Linux (`linux-amd64`, `linux-arm64`) tarballs + `SHA256SUMS` from [GitHub Releases](https://github.com/transpire-dev/pocket-signer/releases/latest) (see [docs/macos.md](docs/macos.md#2-install-the-host-cli) for copy-paste install + `gh attestation verify` commands).
- **Or install with Go (requires Go 1.27+):**

```bash
go install github.com/transpire-dev/pocket-signer/cmd/pocket-signer@latest
```

Make sure `$(go env GOPATH)/bin` (default `~/go/bin`) is in your `PATH`, or copy the binary to `~/.local/bin/pocket-signer`.

- **Or build from a local checkout** (including the headless simulator):

```bash
go build -o ./bin/pocket-signer ./cmd/pocket-signer
go build -o ./bin/pocket-signer-sim ./cmd/pocket-signer-sim
```

### 3. Start the SSH Agent

If you installed via Homebrew, start the background service at login:

```bash
brew services start pocket-signer
```

Or run the agent in the foreground (on macOS without Homebrew, see [docs/macos.md](docs/macos.md#3-run-the-agent-in-the-background) for manual `launchd` setup):

```bash
pocket-signer agent
```

By default, state lives in `~/.config/pocket-signer` (override with `--config-dir` or `$POCKET_SIGNER_CONFIG_DIR`). Point SSH at the socket via `~/.ssh/config` (`IdentityAgent ~/.config/pocket-signer/agent.sock`) or your shell:

```bash
export SSH_AUTH_SOCK=~/.config/pocket-signer/agent.sock
```

You can inspect daemon health and cached keys at any time:

```bash
pocket-signer status
pocket-signer keys
```

### 4. Pair Your iPhone or iPad

Run on your macOS or Linux host:

```bash
pocket-signer pair --name "Work Laptop"
```

Scan the terminal QR code (or paste the printed `pocketsigner://pair?...` URI) in the Pocket Signer app's **Macs** tab (or right-hand **Macs** panel on landscape iPad). Public keys are cached locally on the host so `ssh-add -l` and SSH key negotiation never wake the phone.

### 5. Recommended Workflow: Daily Short-Lived Certificates

#### How Short-Lived Certificates Work (vs. Copying Public Keys Everywhere)

If you are used to copying `~/.ssh/id_*.pub` into `~/.ssh/authorized_keys` on every server:

- **Plain SSH keys** are a guest list taped to every door. Every server has to know every laptop you own, and if a laptop is compromised you have to scrub that key off every machine.
- **Short-lived SSH certificates** are a **12-hour visitor badge**. Every server trusts **one stamp** — your iPhone's public CA key — and checks that the badge's expiration timestamp has not passed.

**One-time server setup (works without root access):** add one `cert-authority` line to `~/.ssh/authorized_keys` on each target machine (or configure `TrustedUserCAKeys` in `/etc/ssh/sshd_config` for host-wide trust):

```text
cert-authority,principals="alice" ssh-mldsa87-p384 AAAA... iPhone Primary
```

You never touch `authorized_keys` again when you rotate laptops, add a backup key, or spin up a fresh container. Once each morning, your host generates a throwaway keypair, your iPhone stamps it for 12 hours behind Face ID, and all day `ssh` runs locally with zero phone prompts, zero push servers, and zero third-party wake-up metadata. When the 12-hour window ends, the badge expires automatically.

> **Where certificates do not apply:** Personal GitHub and GitLab accounts still require plain SSH public keys rather than user CA certificates (GitHub Enterprise supports SSH CAs). For those targets, Pocket Signer signs individual challenges directly with your iPhone key over the same `SSH_AUTH_SOCK` socket.

#### Minting a Daily Certificate

```bash
# Standard OpenSSH user certificate (default 12h lifetime, P-384 subject key)
pocket-signer cert mint \
  --principals "$USER" \
  --type p384 \
  --valid-for 12h \
  --out ~/.ssh/id_pocket_daily \
  --load-agent
```

Approve the certificate request once on your iPhone (the app displays certificate type, key ID, principals, serial, and exact validity window). With `--load-agent`, `pocket-signer agent` serves the ephemeral key + certificate locally in RAM until it expires.

### 6. Headless Dry-Run with `pocket-signer-sim`

You can exercise the full pairing, inspection, signing, and certificate workflow locally without an iPhone:

```bash
# Terminal 1: start the host agent
./bin/pocket-signer agent

# Terminal 2: generate a simulator key and pair
./bin/pocket-signer-sim init
./bin/pocket-signer-sim keygen --algo mldsa87-p384 --label "Sim PQ"

# Start pairing on the host, copy the pocketsigner://pair URI, then:
./bin/pocket-signer-sim pair --uri 'pocketsigner://pair?...' --name "DryRunSim"

# Watch and interactively approve/reject incoming requests:
./bin/pocket-signer-sim watch --host <host-id>
```

## Wake-Up / Push Notification Modes

iOS suspends background apps aggressively. Push notifications are strictly optional and **never contain challenges, hostnames, keys, or signatures**—only a minimal wake-up ping with a `request_id` deep link (`pocketsigner://approve?req=<id>`).

> **TestFlight note:** Pocket Signer runs no hosted push relay server. Public TestFlight users should use `--mode none` (daily short-lived certificates), `--mode ntfy`, or `--mode webhook`. Direct APNs `.p8` requires self-building with your own Apple Developer Team ID ([ios/README.md](ios/README.md)).

Configure per-device push mode on your host:

```bash
# Default: no push (pull manually or use daily short-lived certs)
pocket-signer devices set-push <device-id> --mode none

# ntfy (public or self-hosted)
pocket-signer devices set-push <device-id> --mode ntfy \
  --ntfy-url https://ntfy.example.com/my-topic \
  --ntfy-token "$NTFY_TOKEN"

# Direct APNs with your own Apple Developer .p8 key (self-built app only)
# First configure "apns" in ~/.config/pocket-signer/config.json:
#   "apns": {
#     "team_id": "YOUR_TEAM_ID",
#     "key_id": "YOUR_KEY_ID",
#     "key_path": "/path/to/AuthKey_XXXXXXXXXX.p8",
#     "bundle_id": "com.yourdomain.pocketsigner",
#     "sandbox": true
#   }
pocket-signer devices set-push <device-id> --mode apns \
  --apns-token <device-token-hex>

# Generic HTTPS webhook
pocket-signer devices set-push <device-id> --mode webhook \
  --webhook-url https://hooks.example.com/wake \
  --webhook-token "$WEBHOOK_TOKEN"

# Send a test wake-up notification
pocket-signer push test <device-id>
```

## Security Model

- **Secure Enclave vs. Device-Only Keychain:**
  - On iOS 26+ hardware supporting Secure Enclave ML-DSA-87 and SE P-384, `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` private keys stay inside hardware (`Secure Enclave` badge) and never cross into Go or app RAM.
  - For compatibility keys (`ecdsa-sha2-nistp521`, `ssh-mldsa44-ed25519`) and Simulator/older-OS fallbacks, keys are stored in the iOS Keychain with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + `biometryCurrentSet` and **never** `kSecAttrSynchronizable` (`Keychain (Device-Only)` badge). This prevents iCloud/device-backup exfiltration and eliminates dev-machine user-space key theft, though key bytes exist briefly in app memory during signing (and are explicitly zeroed immediately afterward) and would be exposed under a full iOS kernel/device compromise.
- **Phone-Verified Payloads vs. Untrusted Host Hints:**
  - The phone independently parses raw `to_sign` bytes for standard OpenSSH (`ssh_userauth`, `ssh_sig`, `ssh_certificate`) plus any compiled-in inspection extensions listed in [docs/extensions.md](docs/extensions.md), refusing trailing bytes and falling back to `unknown_raw` on malformed or unrecognized input.
  - Any `client_hint` sent by the host is rendered in a muted **"Mac hint (unverified)"** box separated from the **Phone-Verified Payload**.
  - High-risk operations (unrecognized/malformed `unknown_raw` payloads, key fingerprint mismatches, or policy/extension warnings such as revocations or inconsistent scoped certificates) display a prominent red warning banner.
- **`tailcat` / DERP Relay Metadata Transparency:**
  - Host-to-phone connections run over `tailcat` (WireGuard/Noise), providing end-to-end encryption and mutual authentication pinned to paired node public keys.
  - When NAT traversal routes through public Tailscale DERP relays, those relays **cannot** read challenges, payloads, or signatures, **but they can observe connection timing and endpoint IP addresses**. If you want to avoid public DERP relays entirely, pass `--derp-map-url` to `pocket-signer agent` pointing at your own private DERP map.
- **Post-Quantum Implementation Roadmap:**
  - Native iOS 26+ `ssh-mldsa87-p384` signing uses Apple CryptoKit / Secure Enclave.
  - Adopting a formally verified constant-time ML-DSA implementation such as [`pq-code-package/mldsa-native`](https://github.com/pq-code-package/mldsa-native) for Go/C fallback paths (`ssh-mldsa44-ed25519`) is a tracked hardening milestone.

## Multi-Device & YubiKey Backup ("One Key Is No Key")

Do not copy private keys off your iPhone. Instead, enroll **two independent keys**:

1. **Primary:** Your iPhone key (Face ID ergonomics for daily use).
2. **Backup:** A hardware token (such as a YubiKey 5C PIV P-384 key) or a second iOS device running Pocket Signer.

Authorize **both** public keys in `authorized_keys` or SSH CA trusted-user-CA lists. If your phone is lost or broken:

1. Revoke the lost phone on your host:
   ```bash
   pocket-signer devices list
   pocket-signer devices revoke <device-id>
   ```
2. Log in with your backup key and remove the lost phone's public key from remote servers / CA configs.

## Further Reading

- [docs/macos.md](docs/macos.md) — complete macOS setup guide (TestFlight, `launchd` LaunchAgent, `IdentityAgent`, OpenSSH 10.7, Git commit signing).
- [ios/README.md](ios/README.md) — building `PocketSignerCore.xcframework`, XcodeGen setup, `Local.xcconfig`, APNs setup, and `swift test`.
- [docs/extensions.md](docs/extensions.md) — compiled-in payload and certificate inspection extensions (including `allmyram`).
- [CHANGELOG.md](CHANGELOG.md) — release history and notable changes.
- [SECURITY.md](SECURITY.md) — vulnerability reporting and threat-model scope.
- [docs/design.md](docs/design.md) — original design notes and trade-offs.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
