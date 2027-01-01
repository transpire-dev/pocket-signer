# pocket-signer

An iPhone-backed SSH and short-lived certificate signer for post-quantum hybrid (**ML-DSA-87 + P-384**, **ML-DSA-44 + Ed25519**) and **NIST P-384 / P-521** keys, using Face ID, Apple Secure Enclave / device-only iOS Keychain storage, and `tailcat`.

Long-lived SSH private keys stay off your development machine (macOS or Linux) and live on your iPhone. Before unlocking a key, the iPhone parses the raw SSH signing payload itself (`internal/inspect`) and shows you a phone-verified breakdown of what you are signing.

## Supported Algorithms

| Algorithm | Wire Name | Role | iOS Private Key Storage | Signing Engine |
| :--- | :--- | :--- | :--- | :--- |
| **ML-DSA-87 + P-384** (OpenSSH 10.7) | `ssh-mldsa87-p384` | **Primary (Post-Quantum Hybrid)** | **Secure Enclave** on iOS 26+ hardware (`SecureEnclave.MLDSA87` + SE P-384 when supported); falls back to `Keychain (Device-Only)` | Swift-native (private keys never enter Go) |
| **NIST P-384** | `ecdsa-sha2-nistp384` | **Primary (Broad OpenSSH)** | **Secure Enclave** when supported; falls back to `Keychain (Device-Only)` | Swift-native (private keys never enter Go) |
| **NIST P-521** | `ecdsa-sha2-nistp521` | Compatibility | `Keychain (Device-Only)` (biometric) | Swift-native (`CryptoKit.P521`) |
| **ML-DSA-44 + Ed25519** (OpenSSH 10.6) | `ssh-mldsa44-ed25519` | Compatibility | `Keychain (Device-Only)` (biometric) | Go core (`ps_approve_with_key`, zeroed immediately after call) |

Every key in the iOS app displays a badge (**Secure Enclave** vs **Keychain (Device-Only)**) reflecting where its private key actually resides.

## Android 15 certificate client (experimental)

The [Android port](android/README.md) uses hardware-backed P-384 keys and biometric
approval to issue short-lived SSH user certificates through the existing Linux
agent. It is certificate-only and requires Android 15 plus a suitable hardware
Keystore and strong biometric. See its README for building and device validation.

## Quickstart

### 1. Install or Build the Host CLI (macOS or Linux)

Install with Go:

```bash
go install github.com/transpire-dev/pocket-signer/cmd/pocket-signer@latest
```

Or build from a local checkout (including the headless simulator):

```bash
go build -o ./bin/pocket-signer ./cmd/pocket-signer
go build -o ./bin/pocket-signer-sim ./cmd/pocket-signer-sim
```

### 2. Start the SSH Agent

```bash
./bin/pocket-signer agent
```

By default, state lives in `~/.config/pocket-signer` (override with `--config-dir` or `$POCKET_SIGNER_CONFIG_DIR`). Point your shell at the printed socket:

```bash
export SSH_AUTH_SOCK=~/.config/pocket-signer/agent.sock
```

You can inspect daemon health and cached keys at any time:

```bash
./bin/pocket-signer status
./bin/pocket-signer keys
```

### 3. Pair Your iPhone

Build and install the iOS app following [ios/README.md](ios/README.md), generate a key in the **Keys** tab, then run on your macOS or Linux host:

```bash
./bin/pocket-signer pair --name "Work Laptop"
```

Scan the terminal QR code (or paste the printed `pocketsigner://pair?...` URI) in the iOS app's **Macs** tab. Public keys are cached locally on the host so `ssh-add -l` and SSH key negotiation never wake the phone.

### 4. Recommended Workflow: Daily Short-Lived Certificates

#### How Short-Lived Certificates Work (vs. Copying Public Keys Everywhere)

If you are used to copying `~/.ssh/id_*.pub` into `~/.ssh/authorized_keys` on every server:

- **Plain SSH keys** are a guest list taped to every door. Every server has to know every laptop you own, and if a laptop is compromised you have to scrub that key off every machine.
- **Short-lived SSH certificates** are a **12-hour visitor badge**. Every server trusts **one stamp** — your iPhone's public CA key — and checks that the badge's expiration timestamp has not passed.

**One-time server setup (works without root access):** add one `cert-authority` line to `~/.ssh/authorized_keys` on each target machine (or configure `TrustedUserCAKeys` in `/etc/ssh/sshd_config` for host-wide trust):

```text
cert-authority,principals="alice" ssh-mldsa87-p384 AAAA... iPhone Primary
```

You never touch `authorized_keys` again when you rotate laptops or spin up a fresh container (an independent backup CA must be enrolled separately). Once each morning, your host generates a throwaway keypair, your iPhone stamps it for 12 hours behind Face ID, and all day `ssh` runs locally with zero phone prompts, zero push servers, and zero third-party wake-up metadata. When the 12-hour window ends, the badge expires automatically.

> **Where certificates do not apply:** Personal GitHub and GitLab accounts still require plain SSH public keys rather than user CA certificates (GitHub Enterprise supports SSH CAs). For those targets, Pocket Signer signs individual challenges directly with your iPhone key over the same `SSH_AUTH_SOCK` socket.

#### Minting a Daily Certificate

```bash
# Standard OpenSSH user certificate (default 12h lifetime, P-384 subject key)
./bin/pocket-signer cert mint \
  --principals "$USER" \
  --type p384 \
  --valid-for 12h \
  --out ~/.ssh/id_pocket_daily \
  --load-agent
```

Approve the certificate request once on your iPhone (the app displays certificate type, key ID, principals, serial, and exact validity window). With `--load-agent`, `pocket-signer agent` serves the ephemeral key + certificate locally in RAM until it expires.

#### `allmyram` Day Keys

```bash
./bin/pocket-signer cert mint --allmyram
```

This writes `~/.config/allmyram/day-key` (`0600`) and `day-key-cert.pub` (`0644`).

> **Note:** Unmodified `allmyram` currently checks `CheckOwnerKeyType` for P-256 / Ed25519 owner keys until updated to accept P-384 / P-521 / ML-DSA owner keys.

#### Offline Recovery CA (No Phone Required)

For emergency ("break-glass") access when your Android or iOS device is lost,
broken, or unavailable, enroll a **second, independent software CA** on your
SSH servers. Keep its encrypted private key offline, for example on paper in
a safe. The phone's hardware-backed key is never exported, and normal phone
approval is not bypassed.

The backup is a **CA private key**, not an SSH user certificate. An individual
certificate expires; the CA lets you issue fresh short-lived certificates for
new login keys even years later.

**1. Create the recovery CA once**

On a trusted, preferably offline computer:

```bash
umask 077
pocket-signer cert recovery-ca \
  --out recovery-ca \
  --principals alice
```

Replace `alice` with the intended SSH account or principal. Choose a strong,
distinct passphrase at the hidden terminal prompt and confirm it.

| Output | Purpose |
| :--- | :--- |
| `recovery-ca` (0600) | Encrypted OpenSSH CA private key |
| `recovery-ca.pub` | Public CA key for server enrollment |
| Printed fingerprint and enrollment line | Identify and authorize the recovery CA |

P-384 is the default (broad OpenSSH compatibility). Alternative CA types:
`--type mldsa44-ed25519` (OpenSSH 10.6+, experimental/opt-in on 10.6) and
`--type mldsa87-p384` (OpenSSH 10.7+). Standalone Ed25519 CA generation is
no longer offered; existing Ed25519 backups still restore normally.
The command refuses to overwrite either existing output file.

Print or otherwise retain the **complete encrypted private key**, including its
PEM header and footer, and record its public fingerprint. Keep the passphrase
separately in a secure place. Use a trusted offline printer, account for printer
and spooler history, and avoid cloud backups, shell history, clipboard managers
and logs. Test the restored copy before relying on it; ordinary deletion does
not guarantee erasure of files or backups.

**2. Enroll the public CA on the servers**

Append the actual line printed by the command to the intended account's existing
`~/.ssh/authorized_keys`, alongside (not instead of) the primary phone CA:

```text
restrict,pty,cert-authority,principals="alice" ecdsa-sha2-nistp384 AAAA... pocket-signer-recovery
```

The example key is a placeholder. This trusts the recovery CA for the named
principal and allows a PTY while disabling forwarding and user-rc. Restrict
each server account to its intended principals. Never deploy the CA private
key to a server.

**3. Recover access without the phone**

On a trusted Linux/macOS computer, start a separate local OpenSSH agent in
an isolated shell:

```bash
eval "$(ssh-agent -s)"
```

Restore the encrypted key to an owner-only file (0600), then mint and load a
new temporary login identity:

```bash
pocket-signer cert recovery-mint \
  --ca /path/to/recovery-ca \
  --ca-fingerprint 'SHA256:REPLACE_WITH_RECORDED_FINGERPRINT' \
  --principals alice \
  --valid-for 1h

ssh-add -L
ssh alice@server.example.com
```

Use the recorded CA fingerprint to verify the restored key. If restoring from
paper, use `--ca -` instead of a file: enter the passphrase at the hidden
prompt, paste/type the encrypted PEM on stdin, end the final line with Enter
and press Ctrl-D (EOF). No CA file is written in this mode.

The command generates a fresh Ed25519 login key (or P-384 with `--type p384`),
signs and verifies its user certificate, and adds **only the temporary certified
login key** to the agent at `SSH_AUTH_SOCK` (or `--socket PATH`). The recovery
CA itself never enters the agent; the ephemeral private key is never written to
disk. No phone, pairing, network signing service, or Pocket Signer daemon
is required for minting. For hybrid CAs, the OpenSSH client, agent and server
must understand the CA signature; also check the server's
`CASignatureAlgorithms`. The classical subject key is independent of the CA
type and is not itself post-quantum secure. Hybrid recovery backups use
encrypted OpenSSH PEM (bcrypt/aes256-ctr) and are larger than P-384 backups.

Certificates default to one hour, with a permitted lifetime of 1 minute to
12 hours (whole seconds) and a five-minute pre-issuance clock-skew allowance.
Only PTY use is enabled, and conventional OpenSSH agents receive a lifetime
constraint based on the remaining validity.

To use the existing Pocket Signer daemon instead, explicitly pass
`--control-socket "$HOME/.config/pocket-signer/control.sock"` to
`cert recovery-mint` and use its SSH agent socket for login. The regular
Pocket Signer SSH-agent interface is read-only.

When finished, stop the isolated OpenSSH agent with `ssh-agent -k`.
Certificate expiry prevents new authenticated logins but does not disconnect
already-established SSH sessions.

**4. Protect and test the backup**

Anyone who obtains the private recovery CA and its passphrase can mint their
own certificates. The CLI's lifetime limit is not enforced against someone
who controls the CA; the server's principal and authorization policy still
applies. If the recovery CA may be compromised, remove its public authorization
from every server and enroll a new independent CA. The recovery CA is usable
in software during signing, so do not restore it on a compromised computer.

Run the recovery tests and perform a real recovery drill while your primary
phone still works:

```bash
go test ./internal/cert ./cmd/pocket-signer -run TestRecovery -v
go test ./...
```

See [the offline recovery guide](docs/recovery.md) for detailed operational
and revocation instructions.

### 5. Headless Dry-Run with `pocket-signer-sim`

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

Configure per-device push mode on your host:

```bash
# Default: no push (pull manually or use daily short-lived certs)
./bin/pocket-signer devices set-push <device-id> --mode none

# ntfy (public or self-hosted)
./bin/pocket-signer devices set-push <device-id> --mode ntfy \
  --ntfy-url https://ntfy.example.com/my-topic \
  --ntfy-token "$NTFY_TOKEN"

# Direct APNs with your own Apple Developer .p8 key
# First configure "apns" in ~/.config/pocket-signer/config.json:
#   "apns": {
#     "team_id": "YOUR_TEAM_ID",
#     "key_id": "YOUR_KEY_ID",
#     "key_path": "/path/to/AuthKey_XXXXXXXXXX.p8",
#     "bundle_id": "com.yourdomain.pocketsigner",
#     "sandbox": true
#   }
./bin/pocket-signer devices set-push <device-id> --mode apns \
  --apns-token <device-token-hex>

# Generic HTTPS webhook
./bin/pocket-signer devices set-push <device-id> --mode webhook \
  --webhook-url https://hooks.example.com/wake \
  --webhook-token "$WEBHOOK_TOKEN"

# Send a test wake-up notification
./bin/pocket-signer push test <device-id>
```

## Security Model

- **Secure Enclave vs. Device-Only Keychain:**
  - On iOS 26+ hardware supporting Secure Enclave ML-DSA-87 and SE P-384, `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` private keys stay inside hardware (`Secure Enclave` badge) and never cross into Go or app RAM.
  - For compatibility keys (`ecdsa-sha2-nistp521`, `ssh-mldsa44-ed25519`) and Simulator/older-OS fallbacks, keys are stored in the iOS Keychain with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + `biometryCurrentSet` and **never** `kSecAttrSynchronizable` (`Keychain (Device-Only)` badge). This prevents iCloud/device-backup exfiltration and eliminates dev-machine user-space key theft, though key bytes exist briefly in app memory during signing (and are explicitly zeroed immediately afterward) and would be exposed under a full iOS kernel/device compromise.
- **Phone-Verified Payloads vs. Untrusted Host Hints:**
  - The phone independently parses raw `to_sign` bytes (`ssh_userauth`, `ssh_sig`, `ssh_certificate`, `allmyram_approval`, `allmyram_revocation`, `allmyram_sink_record`, and `unknown_raw`) and refuses trailing bytes.
  - Any `client_hint` sent by the host is rendered in a muted **"Mac hint (unverified)"** box separated from the **Phone-Verified Payload**.
  - High-risk operations (`allmyram_revocation`, unrecognized/malformed `unknown_raw` payloads, or key fingerprint mismatches) display a prominent red warning banner.
- **`tailcat` / DERP Relay Metadata Transparency:**
  - Host-to-phone connections run over `tailcat` (WireGuard/Noise), providing end-to-end encryption and mutual authentication pinned to paired node public keys.
  - When NAT traversal routes through public Tailscale DERP relays, those relays **cannot** read challenges, payloads, or signatures, **but they can observe connection timing and endpoint IP addresses**. If you want to avoid public DERP relays entirely, pass `--derp-map-url` to `pocket-signer agent` pointing at your own private DERP map.
- **Post-Quantum Implementation Roadmap:**
  - Native iOS 26+ `ssh-mldsa87-p384` signing uses Apple CryptoKit / Secure Enclave.
  - Adopting a formally verified constant-time ML-DSA implementation such as [`pq-code-package/mldsa-native`](https://github.com/pq-code-package/mldsa-native) for Go/C fallback paths (`ssh-mldsa44-ed25519`) is a tracked hardening milestone.

## Multi-Device, Hardware Token & Offline Recovery Backup ("One Key Is No Key")

Do not copy private keys off your iPhone. Instead, enroll **two independent keys**:

1. **Primary:** Your phone key (iOS or Android, with biometric approval).
2. **Backup:** A hardware token (such as a YubiKey 5C PIV P-384 key), a second device running Pocket Signer, or an [offline recovery CA](#offline-recovery-ca-no-phone-required).

Authorize the primary and backup public keys in the appropriate server trust configuration. For the offline recovery CA, use the SSH certificate-authority enrollment described above. If your phone is lost or broken:

1. Revoke the lost phone on your host:
   ```bash
   ./bin/pocket-signer devices list
   ./bin/pocket-signer devices revoke <device-id>
   ```
2. Log in with your backup key and remove the lost phone's public key from remote servers / CA configs.

## Further Reading

- [ios/README.md](ios/README.md) — building `PocketSignerCore.xcframework`, XcodeGen setup, `Local.xcconfig`, APNs setup, and `swift test`.
- [docs/recovery.md](docs/recovery.md) — offline recovery CA, paper backup, emergency certificate minting, and revocation.
- [SECURITY.md](SECURITY.md) — vulnerability reporting and threat-model scope.
- [docs/design.md](docs/design.md) — original design notes and trade-offs.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
