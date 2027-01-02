# How to recover server access offline with a recovery CA

Pocket Signer's ordinary iOS workflow keeps the primary CA private key
on the phone. The recovery feature is intentionally separate: it uses an
independent, encrypted software CA for emergencies when the phone is unavailable.
It does not export the phone's CA, bypass biometric approval, enroll a replacement
phone, or automatically fall back to a software key.

The item to back up is the **CA private key**, not an SSH user certificate.
An OpenSSH user certificate is public and expires. An enrolled CA can issue
new short-lived certificates for fresh login keys whenever recovery is needed.

## Prepare once (while normal access still works)

On a trusted, preferably offline machine with the Pocket Signer CLI:

```sh
umask 077
mkdir -p "$HOME/recovery-preparation"
cd "$HOME/recovery-preparation"
pocket-signer cert recovery-ca --out recovery-ca --principals alice
```

Choose and confirm a strong, distinct passphrase at the hidden terminal prompt.
Use the actual SSH account name (or a server-configured principal) instead of
`alice`. Multiple literal principals can be comma-separated. The default CA
is ECDSA P-384 (`--type p384`), which is widely supported. For a hybrid
post-quantum CA, use `--type mldsa44-ed25519` (OpenSSH 10.6+, experimental
and opt-in on 10.6) or `--type mldsa87-p384` (OpenSSH 10.7+).
Standalone Ed25519 can no longer be generated as a recovery CA, but existing
Ed25519 CA backups are still accepted by recovery-mint. The subject key type
of recovery-mint is independent of the CA type and remains Ed25519 or P-384.

Check `ssh -Q key` on your recovery client and effective
`sshd -T | grep casignaturealgorithms` on the server before enrolling a
hybrid CA. The local OpenSSH agent must also support the hybrid CA inside the
certificate. Hybrid CA PEM backups are larger, so test any paper copy.

The command creates:

* `recovery-ca` (0600, encrypted OpenSSH private key; hybrid format uses bcrypt and AES-256-CTR)
* `recovery-ca.pub` (public key; no secret)
* A fingerprint and a ready-to-enroll `authorized_keys` line on stdout

Neither existing file is overwritten. No unencrypted CA private key is written.

Keep the encrypted private key on paper in a safe and/or offline removable
media. Preserve its complete PEM header, base64 text and footer, and keep a
record of the public fingerprint. Retain the passphrase separately in a secure
place you can reach during an emergency. If printing, use a trusted offline
printer and account for printer/spooler history. Do not copy the recovery CA
into cloud storage, shared clipboard managers, shell history, chat, logs, or
your normal SSH-agent configuration. Test your restored copy before discarding
any working backup. Ordinary file deletion does not guarantee erasure on SSDs
or backed-up filesystems.

### Enroll the public CA

Append the exact line printed by the command to the intended account's existing
`~/.ssh/authorized_keys` on each server, in addition to the phone CA entry:

```text
restrict,pty,cert-authority,principals="alice" ecdsa-sha2-nistp384 AAAA... pocket-signer-recovery
```

The example key is only a placeholder. Use the actual public key. The server
trusts this independent CA to sign user certificates for the explicitly listed
principals. PTY is allowed; agent, X11 and port forwarding and user-rc are
disabled. For accounts with separate principals, restrict each account to only
its intended literal name. Keep the existing login path while testing. A
server-wide TrustedUserCAKeys setup is also possible, but requires careful
server-side principal policy; avoid making a personal emergency CA globally
trusted without such policy.

Do not deploy the private CA or replace an existing authorization entry.

## Recover when the phone is unavailable

Use a trusted Linux/macOS machine. Prefer a fresh, **local** OpenSSH agent in
an isolated shell so other identities and forwarded agent sockets are avoided:

```sh
eval "$(ssh-agent -s)"
```

If you restored the encrypted key to a private file (0600), mint a new identity:

```sh
pocket-signer cert recovery-mint \
  --ca /path/to/recovery-ca \
  --ca-fingerprint 'SHA256:REPLACE_WITH_RECORDED_FINGERPRINT' \
  --principals alice \
  --valid-for 1h
```

The fingerprint option checks that the restored CA matches the one enrolled on
the servers. If you have only paper, use `--ca -` instead of a file. Enter the
passphrase at the hidden prompt, then paste/type the encrypted PEM including
both header and footer on stdin. Finish the last line with Enter and press
Ctrl-D (EOF). The command reads the ciphertext from stdin without writing a CA
file. Do not place the PEM or passphrase in shell command arguments.

The command creates a new Ed25519 login key (or P-384 with `--type p384`),
signs its user certificate with the restored CA, verifies it, and loads only
that **certified ephemeral login key** into `SSH_AUTH_SOCK` (or `--socket PATH`).
It never loads the CA into the agent and never writes an ephemeral private key
to disk. No paired phone, network or Pocket Signer daemon is necessary.
Certificates allow PTY only; the default lifetime is one hour (one minute
minimum, twelve hours maximum, whole seconds), plus the existing five-minute
clock-skew allowance before issuance. A conventional OpenSSH agent also gets
a lifetime constraint derived from the remaining certificate lifetime.

```sh
ssh-add -L
ssh alice@server.example.com
```

If you prefer the running Pocket Signer daemon rather than a conventional
OpenSSH agent, explicitly add:

```sh
--control-socket "$HOME/.config/pocket-signer/control.sock"
```

This uses the daemon's existing ephemeral-cert registration (the normal SSH
agent interface of Pocket Signer is read-only). Use its agent socket for SSH.
The command never tries another agent silently.

Once finished, stop the isolated OpenSSH agent:

```sh
ssh-agent -k
```

Or let the certificate expire. Expiry prevents new certificate-authenticated
logins; it does not terminate sessions already established. The CA private key
is necessarily usable in software while signing; Go memory clearing is
best-effort and does not guarantee the absence of all copies. Do not use a
compromised workstation for recovery.

## Revoke or rotate

There is no expiry on the CA public key itself. A person who obtains its
private key plus passphrase can mint their own certificates; the CLI's
lifetime and extension restrictions are not an enforcement mechanism against
someone controlling the CA private key. The server's authorized_keys options
and principal policy still apply. If the CA may be compromised, remove its
authorization line from every server (and any TrustedUserCAKeys file where it
was enrolled), revoke affected credentials as needed, and enroll a new
independent recovery CA. Retire the backup once no longer needed.

## Development tests

```sh
go test ./internal/cert ./cmd/pocket-signer -run 'TestRecovery' -v
go test ./...
```

The recovery tests include encryption and wrong-password checks, no-overwrite
behavior, fingerprint checks, invalid principals/lifetimes, fresh subject keys,
certificate verification and an integration test against the actual OpenSSH
agent when `ssh-agent` is installed. Hybrid interoperability tests detect
support via `ssh -Q key` and skip unsupported algorithms. Run the tests on
OpenSSH 10.7+ to exercise both hybrids.
