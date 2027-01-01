# macOS Setup Guide

This guide walks through installing the `pocket-signer` host CLI on macOS (via Homebrew or prebuilt binaries), running the SSH agent automatically in the background, pairing with the iOS / iPadOS app, and configuring SSH and Git commit signing.

## 1. Install the iOS / iPadOS App

- **TestFlight (easiest, no Xcode required):** [Join the public TestFlight](https://testflight.apple.com/join/WbGUXdmr) on your iPhone or iPad (iOS 17+; iOS 26+ required for `ssh-mldsa87-p384`, with Secure Enclave on supported hardware).
- **Self-build from source:** See [ios/README.md](../ios/README.md) if you want to build with your own Apple Developer Team ID (also required if you want direct `.p8` APNs push notifications).

Open Pocket Signer on your iPhone or iPad, open **Keys**, tap **+**, and create a key:
- Choose **ML-DSA-87 + P-384** (`ssh-mldsa87-p384`) for post-quantum hybrid signing (requires OpenSSH 10.7+ on macOS and remote servers).
- Choose **NIST P-384** (`ecdsa-sha2-nistp384`) for broad compatibility with stock macOS OpenSSH and current Linux servers (Debian, Ubuntu, RHEL, etc.) — still backed by Apple Secure Enclave on iOS.

## 2. Install the Host CLI

### Option A: Homebrew (recommended)

Install the signed and Apple-notarized release binary from [`transpire-dev/homebrew-tap`](https://github.com/transpire-dev/homebrew-tap):

```bash
brew install transpire-dev/tap/pocket-signer
```

To upgrade later:

```bash
brew upgrade pocket-signer
```

*(You can verify the Apple Developer ID signature after installing with `codesign --verify --strict --verbose=2 "$(brew --prefix)/bin/pocket-signer"`.)*

### Option B: Prebuilt Signed & Notarized Binary (no Homebrew or Go required)

Download the latest Apple-signed and notarized macOS tarball from [GitHub Releases](https://github.com/transpire-dev/pocket-signer/releases/latest):

```bash
(
  set -euo pipefail
  VERSION=v0.1.2
  ARCH=$(uname -m | sed 's/x86_64/amd64/')
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  cd "$TMP"

  curl -fsSLO "https://github.com/transpire-dev/pocket-signer/releases/download/${VERSION}/pocket-signer-${VERSION}-darwin-${ARCH}.tar.gz"
  curl -fsSLO "https://github.com/transpire-dev/pocket-signer/releases/download/${VERSION}/SHA256SUMS"
  grep "pocket-signer-${VERSION}-darwin-${ARCH}\.tar\.gz$" SHA256SUMS | shasum -a 256 -c -

  tar -xzf "pocket-signer-${VERSION}-darwin-${ARCH}.tar.gz"
  mkdir -p ~/.local/bin
  install -m 0755 "pocket-signer-${VERSION}-darwin-${ARCH}/pocket-signer" ~/.local/bin/pocket-signer
)
```

*(You can verify the Apple Developer ID signature after installing with `codesign --verify --strict --verbose=2 ~/.local/bin/pocket-signer`. If you have the GitHub CLI installed and want to verify GitHub build provenance too, add `gh attestation verify "pocket-signer-${VERSION}-darwin-${ARCH}.tar.gz" -R transpire-dev/pocket-signer` right before `tar -xzf` inside the subshell.)*

Make sure `~/.local/bin` is in your `PATH` (for example `export PATH="$HOME/.local/bin:$PATH"` in `~/.zshrc`).

### Option C: Install with Go (Go 1.27+)

```bash
brew install go
go install github.com/transpire-dev/pocket-signer/cmd/pocket-signer@latest
```

`go install` places the binary at `$(go env GOPATH)/bin/pocket-signer` (`~/go/bin/pocket-signer` by default). Either add `~/go/bin` to your `PATH` or copy the binary into `~/.local/bin`:

```bash
mkdir -p ~/.local/bin
install -m 0755 "$(go env GOPATH)/bin/pocket-signer" ~/.local/bin/pocket-signer
```

Verify `pocket-signer` is on your `PATH`:

```bash
pocket-signer version
```

## 3. Run the Agent in the Background

> **Run only one background service:** If you previously set up the manual `org.pocketsigner.agent.plist` below and are switching to `brew services`, unload and remove the manual plist first so two agents do not fight over `~/.config/pocket-signer/agent.sock`:
>
> ```bash
> launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/org.pocketsigner.agent.plist
> rm -f ~/Library/LaunchAgents/org.pocketsigner.agent.plist
> ```

### Option A: Homebrew Services (recommended if installed via Homebrew)

Start `pocket-signer agent` now and automatically at login:

```bash
brew services start pocket-signer
```

Check that the daemon is healthy:

```bash
pocket-signer status
```

Useful service management commands:

```bash
# Restart after upgrading pocket-signer or editing ~/.config/pocket-signer/config.json
brew services restart pocket-signer

# Inspect logs
tail -f "$(brew --prefix)/var/log/pocket-signer.log"

# Stop and disable at login
brew services stop pocket-signer
```

### Option B: Manual `launchd` LaunchAgent (if installed without Homebrew)

To start `pocket-signer agent` automatically at login and keep it running in the background:

```bash
mkdir -p ~/Library/Logs/pocket-signer ~/Library/LaunchAgents
chmod 700 ~/Library/Logs/pocket-signer

POCKET_BIN="$(command -v pocket-signer)"

cat <<EOF > ~/Library/LaunchAgents/org.pocketsigner.agent.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>org.pocketsigner.agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>${POCKET_BIN}</string>
		<string>agent</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>${HOME}/Library/Logs/pocket-signer/agent.log</string>
	<key>StandardErrorPath</key>
	<string>${HOME}/Library/Logs/pocket-signer/agent.log</string>
</dict>
</plist>
EOF

chmod 600 ~/Library/LaunchAgents/org.pocketsigner.agent.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/org.pocketsigner.agent.plist
```

Check that the daemon is healthy:

```bash
pocket-signer status
```

Useful service management commands:

```bash
# Restart after upgrading pocket-signer or editing ~/.config/pocket-signer/config.json
launchctl kickstart -k "gui/$(id -u)/org.pocketsigner.agent"

# Inspect logs
tail -f ~/Library/Logs/pocket-signer/agent.log

# Stop and unload
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/org.pocketsigner.agent.plist
```

## 4. Pair Your iPhone or iPad

Run:

```bash
pocket-signer pair --name "$(scutil --get ComputerName)"
```

Scan the QR code in the Pocket Signer app (**Macs → Pair**, or the **Macs** panel on landscape iPad), or paste the printed `pocketsigner://pair?...` URI. Verify your keys synced:

```bash
pocket-signer keys
```

Public keys are cached locally on your Mac, so `ssh-add -l` and SSH key negotiation never wake your phone.

## 5. Wire Up SSH

You have two ways to point SSH at Pocket Signer's agent socket (`~/.config/pocket-signer/agent.sock`):

### Option A: `~/.ssh/config` (`IdentityAgent`) — recommended alongside other agents

If you already use Secretive, 1Password, or Apple's built-in `ssh-agent` and want to opt in per-host (or globally for `ssh` without changing `SSH_AUTH_SOCK` everywhere):

```sshconfig
Host my-server *.example.internal
  IdentityAgent ~/.config/pocket-signer/agent.sock
```

Or use `Host *` to make Pocket Signer the default agent for all SSH connections.

### Option B: Shell-wide `SSH_AUTH_SOCK` (`~/.zshrc`)

Add to `~/.zshrc` so `ssh`, `ssh-add`, and `git` all talk to Pocket Signer automatically:

```zsh
export SSH_AUTH_SOCK="$HOME/.config/pocket-signer/agent.sock"
```

Verify in a new shell:

```bash
ssh-add -l
```

## 6. Stock macOS OpenSSH vs. Homebrew OpenSSH (`ssh-mldsa87-p384`)

- **Stock macOS `/usr/bin/ssh`:** supports **`ecdsa-sha2-nistp384`** (Secure Enclave) and `ecdsa-sha2-nistp521` out of the box across recent macOS releases (and `ssh-mldsa44-ed25519` on macOS 26 with OpenSSH 10.6).
- **Homebrew OpenSSH 10.7+ (required for `ssh-mldsa87-p384`):**

```bash
brew install openssh
```

Make sure `/opt/homebrew/bin` comes before `/usr/bin` in your `PATH`, and confirm:

```bash
ssh -V
# OpenSSH_10.7p2 or newer
```

## 7. Daily Short-Lived Certificates

Add your phone's public key once to `~/.ssh/authorized_keys` on each target server as a user CA (no root required):

```text
cert-authority,principals="alice" ecdsa-sha2-nistp384 AAAA... iPhone P-384
```

(Use your `ssh-mldsa87-p384` key once your servers run OpenSSH 10.7+.)

Once each morning, mint a 12-hour certificate loaded into the agent's RAM:

```bash
pocket-signer cert mint \
  --principals "$USER" \
  --type p384 \
  --valid-for 12h \
  --out ~/.ssh/id_pocket_daily \
  --load-agent
```

Approve once on your phone with Face ID; every `ssh` session for the next 12 hours runs locally with zero phone prompts.

## 8. Git Commit Signing (Optional)

To sign Git commits with a key on your phone:

```bash
# Save your chosen public key line from `pocket-signer keys`
pocket-signer keys | grep -E '^  (ssh-mldsa87-p384|ecdsa-sha2-nistp384) ' | head -n 1 | sed 's/^  //' > ~/.ssh/pocket-signer.pub

git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/pocket-signer.pub
git config --global commit.gpgsign true

# Required if signing with ssh-mldsa87-p384 (needs OpenSSH 10.7+ ssh-keygen)
git config --global gpg.ssh.program /opt/homebrew/bin/ssh-keygen
```

Make sure `SSH_AUTH_SOCK` points to `~/.config/pocket-signer/agent.sock` in your shell when running `git commit`.

## 9. Push Wake-Up Notes for TestFlight Users

Pocket Signer runs **no backend push relay server**. On the public TestFlight build:

- **Daily short-lived certificates (`mode: none`, default):** open the app once in the morning, approve the 12-hour certificate, and no push notifications are needed at all.
- **Per-request wake-up notifications:** use `ntfy` (public `ntfy.sh` or self-hosted) or a generic HTTPS webhook via `pocket-signer devices set-push <device-id> --mode ntfy ...` (see [README.md](../README.md#wake-up--push-notification-modes)).
- **Direct APNs (`.p8`):** Apple scopes APNs `.p8` keys to the app's Apple Developer Team ID, so direct APNs requires self-building the iOS app under your own paid Apple Developer account ([ios/README.md](../ios/README.md)).
