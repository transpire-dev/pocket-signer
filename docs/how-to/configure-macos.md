# How to configure macOS

Use this guide alongside [How to set up Pocket Signer](set-up-pocket-signer.md) for macOS-specific setup: verifying Apple-signed release tarballs without Homebrew, running `launchd` instead of `brew services`, coexisting with Secretive or 1Password via `IdentityAgent`, and upgrading to Homebrew OpenSSH 10.7 for `ssh-mldsa87-p384`.

## Install the prebuilt binary without Homebrew

If you installed via Homebrew (`brew install transpire-dev/tap/pocket-signer`), upgrade with `brew upgrade pocket-signer` and verify the Developer ID signature with:

```bash
codesign --verify --strict --verbose=2 "$(brew --prefix)/bin/pocket-signer"
```

If you prefer not to use Homebrew or Go, download the latest Apple-signed and notarized macOS tarball from [GitHub Releases](https://github.com/transpire-dev/pocket-signer/releases/latest) (replace `vX.Y.Z` with the release tag):

```bash
(
  set -euo pipefail
  VERSION=vX.Y.Z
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

Verify the Apple Developer ID signature afterward:

```bash
codesign --verify --strict --verbose=2 ~/.local/bin/pocket-signer
```

If you have the GitHub CLI (`gh`) installed and signed in, you can also verify GitHub build provenance by running `gh attestation verify "pocket-signer-${VERSION}-darwin-${ARCH}.tar.gz" -R transpire-dev/pocket-signer` inside the subshell before `tar -xzf`.

Ensure `~/.local/bin` is in your `PATH` (for example `export PATH="$HOME/.local/bin:$PATH"` in `~/.zshrc`), then confirm `pocket-signer version`.

## Run the background agent (`brew services` vs. `launchd`)

!!! warning "Run only one background service"
    If you previously set up the manual `org.pocketsigner.agent.plist` below and are switching to `brew services`, unload and remove the manual plist first so two agents do not fight over `~/.config/pocket-signer/agent.sock`:

    ```bash
    launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/org.pocketsigner.agent.plist
    rm -f ~/Library/LaunchAgents/org.pocketsigner.agent.plist
    ```

### Homebrew Services (if installed via Homebrew)

```bash
brew services start pocket-signer
pocket-signer status

# Restart after upgrading pocket-signer or editing ~/.config/pocket-signer/config.json
brew services restart pocket-signer

# Inspect logs
tail -f "$(brew --prefix)/var/log/pocket-signer.log"

# Stop and disable at login
brew services stop pocket-signer
```

### Manual `launchd` LaunchAgent (without Homebrew)

```bash
mkdir -p ~/Library/Logs/pocket-signer ~/Library/LaunchAgents
chmod 700 ~/Library/Logs/pocket-signer

POCKET_BIN="$(command -v pocket-signer)"
test -n "${POCKET_BIN}" || { echo "pocket-signer not found in PATH" >&2; exit 1; }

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

Manage the LaunchAgent:

```bash
pocket-signer status

# Restart after upgrading pocket-signer or editing ~/.config/pocket-signer/config.json
launchctl kickstart -k "gui/$(id -u)/org.pocketsigner.agent"

# Inspect logs
tail -f ~/Library/Logs/pocket-signer/agent.log

# Stop and unload
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/org.pocketsigner.agent.plist
```

*(Tip: use `pocket-signer pair --name "$(scutil --get ComputerName)"` when pairing so your Mac's display name appears in the iOS app.)*

## Wire up SSH alongside other agents

### Option A: `~/.ssh/config` (`IdentityAgent`) — alongside Secretive or 1Password

If you already use Secretive, 1Password, or Apple's built-in `ssh-agent`, opt in per host without changing `SSH_AUTH_SOCK` globally:

```sshconfig
Host my-server *.example.internal
  IdentityAgent ~/.config/pocket-signer/agent.sock

Host github.com
  IdentityAgent ~/.config/pocket-signer/agent.sock
```

Do not add `IdentitiesOnly yes` unless you also set `IdentityFile` to a local `.pub` file — on its own, `IdentitiesOnly yes` tells OpenSSH to ignore agent-only keys and in-RAM daily certificates. If you already have an older `~/.ssh/id_ed25519` registered on GitHub and want to force `github.com` to use your Pocket Signer key, save the `ecdsa-sha2-nistp384` public key to `~/.ssh/pocket-signer.pub` and pair `IdentityFile` with `IdentitiesOnly yes`:

```sshconfig
Host github.com
  IdentityAgent ~/.config/pocket-signer/agent.sock
  IdentityFile ~/.ssh/pocket-signer.pub
  IdentitiesOnly yes
```

Use `Host *` if you want Pocket Signer as the default agent for all SSH connections.

Verify keys served by Pocket Signer's socket (`ssh-add -l` reads `SSH_AUTH_SOCK`, not `~/.ssh/config`):

```bash
SSH_AUTH_SOCK=~/.config/pocket-signer/agent.sock ssh-add -l
```

### Option B: Shell-wide `SSH_AUTH_SOCK` (`~/.zshrc`)

Add to `~/.zshrc` so `ssh`, `ssh-add`, and `git` all talk to Pocket Signer automatically:

```zsh
export SSH_AUTH_SOCK="$HOME/.config/pocket-signer/agent.sock"
```

Verify in a new shell with `ssh-add -l`.

### Option C: Proxy another agent through Pocket Signer

If you want Pocket Signer as your only `SSH_AUTH_SOCK` while still using keys from Secretive, 1Password, or Apple's built-in `ssh-agent`, configure an upstream agent socket. Pocket Signer merges upstream keys into `ssh-add -l`, forwards signing for keys it does not own, and forwards agent mutations and extensions to upstream.

Pass the other agent's socket explicitly (persisted to `config.json` as `upstream_agent_path`):

```bash
pocket-signer agent --upstream-agent /path/to/other-agent.sock
```

Alternatively, start `pocket-signer agent` from a shell whose `SSH_AUTH_SOCK` still points at the other agent; when `upstream_agent_path` is unset, the daemon automatically proxies that original `SSH_AUTH_SOCK`. Then point your shell at Pocket Signer:

```bash
export SSH_AUTH_SOCK="$HOME/.config/pocket-signer/agent.sock"
```

Background services such as `launchd` may not inherit your shell's `SSH_AUTH_SOCK`, so set `upstream_agent_path` (or pass `--upstream-agent`) for those. Pocket Signer refuses an upstream path that resolves to its own agent socket.

## Upgrade to Homebrew OpenSSH for `ssh-mldsa87-p384`

- **Stock macOS `/usr/bin/ssh`:** supports **`ecdsa-sha2-nistp384`** (Secure Enclave) and `ecdsa-sha2-nistp521` out of the box across recent macOS releases (and `ssh-mldsa44-ed25519` on macOS 26 with OpenSSH 10.6).
- **Homebrew OpenSSH 10.7+ (required for `ssh-mldsa87-p384`):**

```bash
brew install openssh
```

Make sure Homebrew's `bin` directory (`/opt/homebrew/bin` on Apple Silicon, `/usr/local/bin` on Intel) comes before `/usr/bin` in your `PATH` (for example via `eval "$(brew shellenv)"` in `~/.zshrc`), and confirm:

```bash
ssh -V
# OpenSSH_10.7p2 or newer
```

Remote servers also need OpenSSH 10.7+ to accept `ssh-mldsa87-p384` keys; see [Algorithms and compatibility](../reference/algorithms.md). *(Note: Homebrew `ssh` does not support Apple's macOS-only `UseKeychain` option in `~/.ssh/config` — wrap any `UseKeychain` entry in `IgnoreUnknown UseKeychain` if you keep legacy passphrase keys alongside Pocket Signer.)*

## Next steps

- [How to use short-lived certificates](short-lived-certificates.md)
- [How to sign Git commits](sign-git-commits.md)
- [How to set up wake-up notifications](wake-up-notifications.md)
