# How to back up and recover keys

Pocket Signer intentionally never exports private keys off your iPhone. Instead, follow **"one key is no key"**: enroll a second, independent backup key wherever you trust your iPhone key.

## Know what invalidates iPhone keys

- **Device-only storage (`ThisDeviceOnly`):** private keys are excluded from iCloud Keychain and encrypted device backups. Restoring a new iPhone from an iCloud backup will **not** transfer your Pocket Signer keys.
- **Biometry binding (`biometryCurrentSet`):** resetting Face ID, re-enrolling Face ID, or disabling your iPhone passcode permanently invalidates existing biometric-bound keys on that device.

Enroll your backup key *before* you depend on Pocket Signer for production access.

## 1. Enroll an independent backup key

Pick whichever backup fits your workflow best:

- **A second iPhone or iPad** running Pocket Signer (same Face ID ergonomics, independent device).
- **A hardware security key** (for example a YubiKey 5C PIV P-384 key, or a FIDO2 `ed25519-sk` key where supported).
- **An offline passphrase-protected key** generated on a trusted machine and stored in your password manager or offline vault for break-glass recovery.

Authorize **both** public keys everywhere you authenticate:

- **On servers using `~/.ssh/authorized_keys`:** place your backup public key on its own line alongside your iPhone's `cert-authority` (or plain key) line:

```text
cert-authority,principals="alice" ssh-mldsa87-p384 AAAA... iPhone Primary
ecdsa-sha2-nistp384 AAAA... Backup Key
```

- **On GitHub / GitLab:** add the backup public key as a second Authentication Key (and Signing Key if needed).

## 2. Recover from a lost or broken phone

1. **Revoke the lost phone on your host** so it can no longer connect or respond to signing requests:

```bash
pocket-signer devices list
pocket-signer devices revoke <device-id>
```

2. **Clear any in-RAM daily certificate** (if you minted a 12-hour certificate before losing the phone, or if your laptop was also compromised): restart `pocket-signer agent` (`brew services restart pocket-signer`, `launchctl kickstart`, or `systemctl --user restart pocket-signer.service`).
3. **Remove the lost phone's public key from remote targets:** log in using your backup key and delete the lost phone's `cert-authority` or public key line from `~/.ssh/authorized_keys` (or `/etc/ssh/trusted_user_ca_keys.pub`) and from GitHub/GitLab.
4. **Enroll your replacement phone:** pair the new device with `pocket-signer pair` and authorize its new public key.
