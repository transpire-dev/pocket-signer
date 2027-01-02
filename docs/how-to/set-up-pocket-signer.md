# How to set up Pocket Signer

Install Pocket Signer on your iPhone or iPad and your macOS or Linux machine, pair them, and complete your first SSH login or GitHub push.

You do not need a Tailscale account or the Tailscale app. Host and phone connect over `tailcat` (WireGuard) across Wi-Fi or cellular; see [How Pocket Signer works](../explanation/how-pocket-signer-works.md) for the architecture.

## Before you start

- An iPhone or iPad running iOS 17+ (iOS 26+ for post-quantum hybrid `ssh-mldsa87-p384`).
- A macOS or Linux host.
- Check the OpenSSH version on your local host and any server you plan to log into:

```bash
ssh -V
ssh user@your-server 'ssh -V'
```

If your servers or GitHub do not yet run OpenSSH 10.7+, create a **NIST P-384** (`ecdsa-sha2-nistp384`) key alongside **`ssh-mldsa87-p384`**. Both use Apple Secure Enclave on supported hardware; see [Algorithms and compatibility](../reference/algorithms.md).

## 1. Install the iOS / iPadOS app and create a key

1. Join the [public TestFlight](https://testflight.apple.com/join/WbGUXdmr) on your iPhone or iPad. *(If you want to build from source under your own Apple Developer Team ID, see the **Developing Pocket Signer** tab.)*
2. Open Pocket Signer, go to **Keys**, tap **+**, and create a key:
   - Choose **ML-DSA-87 + P-384** (`ssh-mldsa87-p384`) for post-quantum hybrid signing on OpenSSH 10.7+ hosts and servers.
   - Choose **NIST P-384** (`ecdsa-sha2-nistp384`) for GitHub, stock macOS `/usr/bin/ssh`, and Linux servers running OpenSSH < 10.7.

Every key shows a badge (**Secure Enclave** or **Keychain (Device-Only)**) reflecting its actual storage on your device.

## 2. Install the host CLI

Choose the install method that fits your machine:

### Homebrew (recommended on macOS and Linuxbrew)

Installs the Apple-signed and notarized macOS binary (or Linux tarball) from [`transpire-dev/homebrew-tap`](https://github.com/transpire-dev/homebrew-tap):

```bash
brew install transpire-dev/tap/pocket-signer
```

### Prebuilt binary (Linux, no Homebrew or Go)

Replace `vX.Y.Z` with the latest tag from [GitHub Releases](https://github.com/transpire-dev/pocket-signer/releases/latest):

```bash
(
  set -euo pipefail
  VERSION=vX.Y.Z
  ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  cd "$TMP"

  curl -fsSLO "https://github.com/transpire-dev/pocket-signer/releases/download/${VERSION}/pocket-signer-${VERSION}-linux-${ARCH}.tar.gz"
  curl -fsSLO "https://github.com/transpire-dev/pocket-signer/releases/download/${VERSION}/SHA256SUMS"
  grep "pocket-signer-${VERSION}-linux-${ARCH}\.tar\.gz$" SHA256SUMS | sha256sum -c -

  tar -xzf "pocket-signer-${VERSION}-linux-${ARCH}.tar.gz"
  mkdir -p ~/.local/bin
  install -m 0755 "pocket-signer-${VERSION}-linux-${ARCH}/pocket-signer" ~/.local/bin/pocket-signer
)
```

For macOS without Homebrew (including `codesign` and `gh attestation verify`), see [How to configure macOS](configure-macos.md#install-the-prebuilt-binary-without-homebrew).

### Go (Go 1.27+)

```bash
go install github.com/transpire-dev/pocket-signer/cmd/pocket-signer@latest
```

Ensure `$(go env GOPATH)/bin` (default `~/go/bin`) or `~/.local/bin` is in your `PATH`, and confirm with `pocket-signer version`.

## 3. Start the SSH agent

### With Homebrew

```bash
brew services start pocket-signer
```

### Linux (`systemd --user`)

Create `~/.config/systemd/user/pocket-signer.service`:

```ini
[Unit]
Description=Pocket Signer SSH Agent
After=network-online.target

[Service]
ExecStart=%h/.local/bin/pocket-signer agent
Restart=on-failure

[Install]
WantedBy=default.target
```

*(Adjust `ExecStart` to match `command -v pocket-signer` if you installed via `go install` (`%h/go/bin/pocket-signer`) or Linuxbrew.)*

Enable and start it:

```bash
systemctl --user daemon-reload
systemctl --user enable --now pocket-signer.service
```

### Foreground (quick test)

Run `pocket-signer agent` in one terminal and run the remaining commands in a second terminal. For manual macOS `launchd` setup without Homebrew, see [How to configure macOS](configure-macos.md#run-the-background-agent-brew-services-vs-launchd).

## 4. Pair your iPhone or iPad

Run on your host:

```bash
pocket-signer pair --name "Work Laptop"
```

In the Pocket Signer app, open **Macs** (or the right-hand **Macs** panel on landscape iPad), scan the terminal QR code, or paste the printed `pocketsigner://pair?...` URI.

Verify the daemon is running and your public keys synced:

```bash
pocket-signer status
pocket-signer keys
```

Keys you create, rename, or delete in the app sync automatically to online paired hosts; tap **Sync Keys** in the app's **Macs** view if a host was offline when you made a change.

## 5. Point SSH at the agent and test your first login

Export `SSH_AUTH_SOCK` for your current shell (or make it permanent via `~/.ssh/config` `IdentityAgent` or `~/.zshrc` / `~/.bashrc`; see [How to configure macOS](configure-macos.md#wire-up-ssh-alongside-other-agents)):

```bash
export SSH_AUTH_SOCK=~/.config/pocket-signer/agent.sock
ssh-add -l
```

`ssh-add -l` reads locally cached public keys and never wakes your phone.

### Option A: Log in to a Linux or macOS server (plain key)

Copy the matching public key line from `pocket-signer keys` (or tap **Copy authorized_keys Line** in the iOS app's **Keys** tab) — use **`ssh-mldsa87-p384`** if both your host and server run OpenSSH 10.7+, or **`ecdsa-sha2-nistp384`** for older OpenSSH — and append it to `~/.ssh/authorized_keys` on the target server (ensuring `~/.ssh` is `0700` and `authorized_keys` is `0600`).

Open a second terminal (keeping your existing session open) and test with `SSH_AUTH_SOCK` pointing at Pocket Signer:

```bash
SSH_AUTH_SOCK=~/.config/pocket-signer/agent.sock ssh user@your-server
```

!!! note "90-second approval window"
    By default, signing requests expire after **90 seconds** (`sign_timeout_seconds` in `config.json`). With wake-up push notifications off (the default `--mode none` in `pocket-signer push configure`), open Pocket Signer on your phone, pull to refresh if needed, inspect the **Phone-Verified Payload**, and approve with Face ID.

### Option B: Connect to GitHub

1. Copy your **`ecdsa-sha2-nistp384`** public key line from `pocket-signer keys` or the iOS app.
2. In GitHub, open **Settings → SSH and GPG keys → New SSH key**, keep **Key type: Authentication Key**, and paste the public key.
3. Test authentication and approve on your phone:

```bash
SSH_AUTH_SOCK=~/.config/pocket-signer/agent.sock ssh -T git@github.com
```

*(If you already have an older `~/.ssh/id_ed25519` registered on GitHub, OpenSSH may try that file before the agent — see [Wire up SSH alongside other agents](configure-macos.md#wire-up-ssh-alongside-other-agents) to pin GitHub to Pocket Signer.)*

## Where to go next

- [How to use short-lived certificates](short-lived-certificates.md) — approve once each morning for 12 hours of zero-prompt local SSH.
- [How to configure macOS](configure-macos.md) — `launchd`, coexisting with Secretive/1Password via `IdentityAgent`, and Homebrew OpenSSH 10.7 (`ssh-mldsa87-p384`).
- [How to sign Git commits](sign-git-commits.md) — sign Git commits with your iPhone key.
- [How to set up wake-up notifications](wake-up-notifications.md) — optional `ntfy`, webhook, or direct APNs wake-up pings.
- [How to back up and recover keys](backup-and-recovery.md) — enroll a second key before you rely on Pocket Signer daily.
- [Security model](../explanation/security-model.md) — how Secure Enclave storage, payload verification, and `tailcat` work.
