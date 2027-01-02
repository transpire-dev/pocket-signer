# Inspection extensions

Pocket Signer parses every raw signing payload on the phone before unlocking a key. Because the host requesting a signature is treated as untrusted, **inspection extensions are always compiled into the phone binary** rather than loaded dynamically or supplied by the host.

Core OpenSSH support lives in [`internal/inspect/ssh.go`](https://github.com/transpire-dev/pocket-signer/blob/main/internal/inspect/ssh.go) (`ssh_userauth`, `ssh_sig`, and `ssh_certificate`) and contains no application-specific rules. Tool-specific payload parsers and certificate validators live in separate `internal/inspect/ext_<name>.go` files and are registered in a single explicit list (`compiledExtensions`) in [`internal/inspect/inspect.go`](https://github.com/transpire-dev/pocket-signer/blob/main/internal/inspect/inspect.go).

Call `inspect.Extensions()` to inspect the exact metadata (`Name`, `Summary`, `DocPath`, `Kinds`) for every compiled-in extension.

## Extension contract

Each extension implements an `inspect.Extension` value with two optional hooks:

- **`InspectRaw(toSign []byte, keyAlgo, keyFingerprint string) (Summary, bool, error)`**
  - Recognizes tool-specific non-SSH binary signing payloads by an unambiguous magic prefix.
  - Returns `matched = false` if the payload does not belong to this extension.
  - Must parse the entire payload strictly and reject trailing bytes (`!r.eof()`). Returning `matched = true` with a non-nil `error` fails closed to `unknown_raw` with `HighRisk: true`.
- **`InspectCert(parsed *crypto.ParsedCert, summary *Summary)`**
  - Runs after core OpenSSH certificate parsing (`inspectCertificate`) has decoded and verified standard fields (CA fingerprint match, validity ordering, principals, options, and extensions).
  - Validates tool-specific certificate conventions (scope, principal constraints, lifetime bounds, or disallowed critical options).
  - Must base identity on signed certificate fields (such as certificate type and principals), never solely on host-chosen metadata like `KeyID`, and must set `summary.HighRisk = true` plus a clear warning whenever a certificate claims a special role without matching its signed scope.

### Adding a new extension

1. Create `internal/inspect/ext_<name>.go` defining `<name>Extension` and its parsers/validators.
2. Add comprehensive tests in `internal/inspect/ext_<name>_test.go` covering valid payloads, owner/CA fingerprint mismatches, spoofing attempts, trailing bytes, and truncation.
3. Register `<name>Extension` in `compiledExtensions` in `internal/inspect/inspect.go`.
4. Document its payload kinds, certificate validation rules, and usage in this file.
5. Rebuild `build/PocketSignerCore.xcframework` (`./scripts/build-xcframework.sh`) so the iOS app picks up the compiled Go core.

---

## Compiled-in extensions

### `allmyram`

[`allmyram`](https://github.com/transpire-dev/allmyram) runs sandboxed development jobs across machines you already own over `tailcat`, using an SSH owner key to approve client keys, sink records, and short-lived day-key certificates.

- **Source:** [`internal/inspect/ext_allmyram.go`](https://github.com/transpire-dev/pocket-signer/blob/main/internal/inspect/ext_allmyram.go)
- **Tests:** [`internal/inspect/ext_allmyram_test.go`](https://github.com/transpire-dev/pocket-signer/blob/main/internal/inspect/ext_allmyram_test.go)
- **Custom payload kinds:**
  - `allmyram_approval` (`allmyram-client-key-v1\0`) — approves an `allmyram` client key; warns (`HighRisk`) if the embedded owner key fingerprint does not match the signing key.
  - `allmyram_revocation` (`allmyram-revoke-v1\0`) — revokes an `allmyram` client key; always marked `HighRisk`.
  - `allmyram_sink_record` (`allmyram-sink-record-v1\0`) — updates or clears an `allmyram` sink record (validates 0-byte or 32-byte node key and owner fingerprint match).
- **SSH certificate rules (`InspectCert`):**
  - Recognizes an `allmyram` day-key certificate strictly by signed scope: `UserCert` with sole principal `allmyram-day-key`.
  - Flags certificates exceeding `24h10m` (24 hours + 5 minutes clock skew on each end) or carrying any critical options as `HighRisk`.
  - Flags spoofed certificates whose `KeyID` is `"allmyram day key"` without matching that user-certificate / `allmyram-day-key` scope as `HighRisk`.

#### Using Pocket Signer with `allmyram`

Use a version of `allmyram` that supports your owner key algorithm. For a new installation, find your owner key's fingerprint with `ssh-add -l` while `SSH_AUTH_SOCK` points at `pocket-signer agent`, then run:

```bash
allmyram init --owner-key "$OWNER_FINGERPRINT" --agent-socket "$SSH_AUTH_SOCK"
```

`allmyram` manages its own day-key files and renewal lock directly through `SSH_AUTH_SOCK`. To renew immediately, run:

```bash
allmyram renew-day-key
```

!!! note
    Unlike plain OpenSSH `authorized_keys` / `TrustedUserCAKeys` setups, an `allmyram` installation has a single owner key.
