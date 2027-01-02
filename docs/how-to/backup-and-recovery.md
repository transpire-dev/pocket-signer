# How to back up and recover keys

Pocket Signer never exports Secure Enclave private keys off your iPhone. Enroll at least one independent backup key before relying on Pocket Signer for production access (see [Security model](../explanation/security-model.md) for iCloud, Face ID, and paper-recovery trade-offs).

## 1. Create a backup key

Choose the backup type that fits your setup:

### Option A: Create an iOS offline paper recovery key (`PSREC1`)

Use this if you want a non-electronic `ssh-mldsa87-p384` backup stored in a physical safe without touching a laptop. Requires iOS 26+ and **OpenSSH 10.7+** on both client and servers (on macOS, install Homebrew OpenSSH as shown in [How to configure macOS](configure-macos.md)).

1. Open Pocket Signer → **Keys** → **+** → **Create Paper Recovery Key…**.
2. Grant Camera permission if prompted.
3. Enter a label (for example `Paper Recovery Key`) and choose a strong, unique passphrase (at least 12 characters). Store the passphrase separately from the printed sheet, such as in your password manager.
4. Tap **Print Recovery Sheet** to print via AirPrint.
   - If your printer does not support AirPrint, tap **Export Recovery Sheet PDF…**, send the PDF directly to your printer, keep it out of iCloud Drive or Photos, and delete the file after printing (the PDF file itself is not password-encrypted; deriving the private key still requires your passphrase).
5. Tap **Verify Printed Sheet**, scan the physical printed QR code, and re-enter your passphrase. Verification checks the full 256-bit fingerprint without storing private key bytes on the phone.
6. On **Enroll Key (5/5)** (or later on the **Paper Backup (Off-Device)** row), copy the **Direct SSH Key** line or **SSH User CA** (`cert-authority`) line to enroll on your servers.

### Option B: Create a backup key on a second iPhone or iPad

1. Install Pocket Signer on your second iOS device (such as an iPad).
2. Open **Keys** → **+** → **New Signing Key**, generate an independent key (`ssh-mldsa87-p384` or `ecdsa-sha2-nistp384`), and copy its `authorized_keys` line.

### Option C: Create a hardware token or standard OpenSSH backup key

- **Hardware security key:** generate a resident key on a YubiKey 5C PIV P-384 or FIDO2 `ed25519-sk` token using its vendor tooling.
- **CLI-first offline key:** generate a passphrase-protected key on a trusted machine with `ssh-keygen` and load it with `ssh-add` during recovery.

### Option D: Create an offline recovery CA (software CA)

If you want an emergency CA that works without a phone, browser, or hardware token, create an independent passphrase-encrypted software CA with `pocket-signer cert recovery-ca`, keep its private key offline (for example on paper in a safe), and enroll its public `cert-authority` line on your servers. Recovery mints a fresh short-lived login certificate from that CA without exporting the phone's key or bypassing phone approval. Follow [How to recover server access offline with a recovery CA](offline-recovery-ca.md) for creation, enrollment, recovery, and rotation.

## 2. Enroll the backup public key

Authorize both your primary key and your backup key everywhere you authenticate:

- **Servers (`~/.ssh/authorized_keys`):** place the backup public key on its own line alongside your primary key or CA:

```text
cert-authority,principals="alice" ssh-mldsa87-p384 AAAA... iPhone Primary
restrict,pty,cert-authority,principals="alice" ssh-mldsa87-p384 AAAA... Paper Recovery Key
```

  The `restrict,pty,` prefix on the backup CA line limits break-glass certificates to an interactive shell (disabling port, agent, and X11 forwarding). If you use host-wide `TrustedUserCAKeys` in `/etc/ssh/sshd_config`, add the raw public key line without `authorized_keys` options.
- **GitHub / GitLab:** add an **Option B** or **Option C** backup key (`ecdsa-sha2-nistp384` or `ed25519`) as a second Authentication Key (and Signing Key if needed). GitHub does not yet accept `ssh-mldsa87-p384` keys from Option A (`PSREC1`).

### Test your paper backup before relying on it

Pocket Signer tracks **Sheet Verified** (shown as `"Sheet Verified — Enroll & Test"` with the verification timestamp). Confirming server acceptance (**Enrollment Tested**) is a manual login check you perform yourself:

1. Tap **Test Scan Backup…** on the **Paper Backup (Off-Device)** row to confirm the printed QR still scans and your passphrase works (keeps zero private key bytes in Keychain).
2. Run an end-to-end drill on a second iOS 26+ device: recover the sheet, authenticate to a target server (direct SSH or `pocket-signer cert mint`), and wipe the temporary key afterward.

## 3. Recover from a lost or broken phone

### Using a second device or hardware key

1. Revoke the lost phone on your host:

```bash
pocket-signer devices list
pocket-signer devices revoke <device-id>
```

2. If you minted a short-lived daily certificate before losing the phone, restart `pocket-signer agent` (`brew services restart pocket-signer`, `launchctl kickstart -k "gui/$(id -u)/org.pocketsigner.agent"`, or `systemctl --user restart pocket-signer.service`) to clear any in-RAM certificate.
3. Log in with your backup key and remove the lost phone's public key or `cert-authority` line from `~/.ssh/authorized_keys`, `/etc/ssh/trusted_user_ca_keys.pub`, and GitHub/GitLab.
4. Pair your replacement phone with `pocket-signer pair` and authorize its new public key.

### Using an offline recovery CA

If you prepared an offline recovery CA (Option D), restore its encrypted private key on a trusted Linux/macOS machine and mint a temporary certified login key with `pocket-signer cert recovery-mint`, as described in [How to recover server access offline with a recovery CA](offline-recovery-ca.md). This path does not require the phone or a Pocket Signer daemon.

### Using an iOS paper recovery sheet (`PSREC1`)

Restoring a `PSREC1` sheet requires a replacement iPhone or iPad running iOS 26+ so long-lived private keys never touch a laptop. For an emergency software CA that runs on a trusted laptop without a phone, use the [offline recovery CA](offline-recovery-ca.md) instead.

1. Install Pocket Signer on a replacement iPhone or iPad (iOS 26+) and open **Keys → Recover from Paper Backup…** (also under **+**).
2. Scan the QR code (or tap **Enter Code Manually** and type the `PSREC1` fallback rows) and enter your recovery passphrase.
3. Confirm the displayed `SHA256:...` fingerprint matches the printed sheet, review the red **"Here Be Dragons"** warning, and tap **Load Recovery Key**.
4. Pair your Mac (`pocket-signer pair --name "Work Laptop"`). If the Mac rejects key sync because it still associates that fingerprint with a lost device, revoke the old device first and retry syncing:

```bash
pocket-signer devices list
pocket-signer devices revoke <old-device-id>
```

5. Regain server access using OpenSSH 10.7+:
   - **Direct key:** run `ssh` via `IdentityAgent ~/.config/pocket-signer/agent.sock`.
   - **CA enrollment:** mint a short-lived user certificate (`cert mint` requires `--load-agent` and/or `--out <path>`):

```bash
pocket-signer cert mint \
  --ca <fingerprint> \
  --principals <user> \
  --load-agent
```

6. Generate and enroll a **new** Secure Enclave primary key on your servers, confirm login with the new key, and remove the lost phone's old public key.
7. Tap **Wipe Recovery Key** from the red banner, swipe action, or row menu to remove the temporary recovery key from the phone and sync removal to paired Macs. If any Mac was offline, tap **Retry Sync** under **Hosts Still Need Sync** once it reconnects.

## 4. Revoke an exposed paper recovery sheet

Wiping a phone does not revoke server trust. If a printed sheet or exported PDF is lost, photographed, or exposed:

1. Remove the backup's `ssh-mldsa87-p384` public key from `~/.ssh/authorized_keys` and any `TrustedUserCAKeys` file on every server.
2. Wait out active short-lived certificates (default `12h`) or deploy OpenSSH `RevokedKeys` (`KRL`) to reject them immediately.
3. Tap **Wipe Recovery Key** on any device holding the key and confirm every paired Mac syncs.
4. Create, print, verify, and enroll a new paper recovery sheet with a fresh `paper_seed` and fresh passphrase.

The same server-side revocation applies to an offline recovery CA: remove its `cert-authority` line from `~/.ssh/authorized_keys` and any `TrustedUserCAKeys` file, then enroll a new independent recovery CA and retire the old backup.

For byte layouts, derivation equations, and the canonical test vector, see [Paper recovery format (`PSREC1`)](../reference/paper-recovery-format.md).
