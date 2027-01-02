# How to use short-lived certificates

Trust your iPhone's public key once as an OpenSSH User CA on your servers, then mint a 12-hour visitor-badge certificate each morning so `ssh` runs locally all day with zero phone prompts.

For why short-lived certificates are safer and lower-friction than copying static keys everywhere, see [How Pocket Signer works](../explanation/how-pocket-signer-works.md#why-short-lived-certificates).

!!! note "Where certificates do not apply"
    Personal GitHub and GitLab accounts require plain SSH public keys rather than user CA certificates (GitHub Enterprise supports SSH CAs). For personal GitHub/GitLab, follow [Connect to GitHub](set-up-pocket-signer.md#option-b-connect-to-github).

## 1. Export your iPhone CA public key

List your synced keys on the host and copy the full public key line for the key you want to act as your User CA (or tap **Copy authorized_keys Line** in the iOS app's **Keys** tab):

```bash
pocket-signer keys
```

!!! warning "Match your server's OpenSSH version"
    The target server's `sshd` must support your **CA key's algorithm**, regardless of `--type` on the ephemeral subject key. Use your **`ssh-mldsa87-p384`** key on servers running OpenSSH 10.7+, or your **`ecdsa-sha2-nistp384`** key on servers running older OpenSSH releases. Check with `ssh user@host 'ssh -V'`.

## 2. Trust the CA key on each server (one-time)

### Per-user setup (no root required)

On each target server, append one `cert-authority` line to `~/.ssh/authorized_keys`, replacing `alice` with your **remote Linux username** (for example `ubuntu` or `deploy`):

```text
cert-authority,principals="alice" ssh-mldsa87-p384 AAAA... iPhone Primary
```

Ensure permissions are strict:

```bash
chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys
```

Keep your current SSH session open until you verify a new login in a second terminal.

### Host-wide setup (root access)

If you manage `/etc/ssh/sshd_config`, save your CA public key line (without the `cert-authority,...` prefix) to `/etc/ssh/trusted_user_ca_keys.pub` and add:

```text
TrustedUserCAKeys /etc/ssh/trusted_user_ca_keys.pub
```

Then reload `sshd`.

## 3. Mint a daily certificate

### In-RAM only (recommended — no private key written to disk)

```bash
pocket-signer cert mint \
  --principals "alice" \
  --type p384 \
  --valid-for 12h \
  --load-agent
```

If your phone has more than one key synced, pass `--ca` with the `SHA256:...` fingerprint shown by `pocket-signer keys`:

```bash
pocket-signer cert mint \
  --ca "SHA256:..." \
  --principals "alice" \
  --type p384 \
  --valid-for 12h \
  --load-agent
```

With `--load-agent` alone, `pocket-signer agent` generates a throwaway subject keypair, gets it signed by your phone, and serves the certificate purely in RAM until it expires. The agent handles the whole request through its existing `tailcat` signing connection: if a valid certificate matching `--ca`, `--type`, `--key-id`, and `--principals` is already loaded, it reuses that certificate without waking your phone; otherwise it requests a new signature and loads it.

### Also write the ephemeral key and certificate to disk (optional)

If a tool requires a certificate path on disk, add `--out`:

```bash
pocket-signer cert mint \
  --principals "alice" \
  --type p384 \
  --valid-for 12h \
  --out ~/.ssh/id_pocket_daily \
  --load-agent
```

This writes the throwaway 12-hour private key to `~/.ssh/id_pocket_daily` (`0600`) and the signed certificate to `~/.ssh/id_pocket_daily-cert.pub` (`0644`). Your long-lived CA private key remains on your iPhone.

## 4. Approve on your phone and inspect the loaded cert

Open Pocket Signer on your iPhone within the 90-second approval window (pull to refresh if push notifications are off), verify the certificate type, key ID, principals, serial, and validity window, and approve with Face ID.

Inspect loaded ephemeral certificates and their expiration time:

```bash
pocket-signer keys
pocket-signer status
```

Because `--load-agent` keeps ephemeral certificates in agent RAM, rebooting your host or restarting `pocket-signer agent` clears them — simply run `pocket-signer cert mint` again.

For all `cert mint` flags (`--type`, `--key-id`, `--valid-for`, `--ca`), see [CLI and configuration](../reference/cli.md#cert-mint).
