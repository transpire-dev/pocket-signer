# Paper recovery format (`PSREC1`)

Pocket Signer's offline paper recovery format (`PSREC1`) encodes a 32-byte random `paper_seed`, a 4-byte header, and a 4-byte public-key check as a 76-character BIP-350 Bech32m string. Combined with a user passphrase via Argon2id and HKDF-SHA512, it deterministically derives an `ssh-mldsa87-p384` keypair on iOS 26+ (or macOS 26+ in the cross-language test harness) without storing private keys on workstations or in cloud backups.

For step-by-step creation, enrollment, drills, and emergency recovery procedures, see [How to back up and recover keys](../how-to/backup-and-recovery.md).

All slice intervals use **half-open** notation (`[start:end)`). All multi-byte integers are **big-endian**. All ASCII domain strings omit NUL terminators.

## Binary payload layout (40 bytes)

| Slice | Length | Field | v1 Value / Decode Rule |
| :--- | :--- | :--- | :--- |
| `[0:1]` | `1` | `algorithm` | `0x01` = `ssh-mldsa87-p384` (reject any other value) |
| `[1:2]` | `1` | `argon2_time` | `uint8`; must equal `3` in v1 |
| `[2:3]` | `1` | `argon2_mem_log2_kib` | `uint8`; must equal `16` (2^16 KiB = 65,536 KiB = 64 MiB) in v1 |
| `[3:4]` | `1` | `argon2_threads` | `uint8`; must equal `4` (RFC 9106 §4 memory-constrained profile) in v1 |
| `[4:8]` | `4` | `pubkey_check` | First 4 bytes of `SHA256(pubKeyBlob)` |
| `[8:40]` | `32` | `paper_seed` | 32 random bytes from `SecRandomCopyBytes` (fail if status ≠ `errSecSuccess`) |

Let `header4 = payload[0:4]` and `paper_seed = payload[8:40]`.

Decoders accept only `algorithm = 0x01`, `argon2_time = 3`, `argon2_mem_log2_kib = 16`, and `argon2_threads = 4`. Rejecting other parameter combinations prevents a checksum-valid untrusted QR code from forcing larger memory or CPU allocations on iOS. Future profiles require a new HRP (for example `psrec2`) or a new spec version.

## BIP-350 Bech32m encoding

1. Convert the 40-byte payload (`320` bits) into 64 unsigned 5-bit values in big-endian bit order (zero padding bits).
2. Encode using **BIP-350 Bech32m**:
   - Lowercase HRP: `"psrec"`
   - Separator: `"1"` (part of Bech32m syntax, independent of format versioning)
   - Alphabet: `qpzry9x8gf2tvdw0s3jn54khce6mua7l`
   - Checksum constant: `BECH32M_CONST = 0x2bc830a3` (6 checksum characters)
3. Uppercase the full 76-character result for QR encoding and printing:
   - Prefix: `PSREC1` (6 characters)
   - Body + checksum: 70 characters from `QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L` (excludes `1`, `B`, `I`, and `O`, avoiding `0/O`, `1/I/L`, and `8/B` ambiguity)
   - All 76 characters fall in the QR Alphanumeric character set (`0-9`, `A-Z`), fitting a Version 5-Q QR code (`37 × 37` modules, Level Q codeword error correction) rendered with at least a 4-module quiet zone.
4. On the printed `595 × 792 pt` sheet (safe intersection of US Letter and A4), print `PSREC1` on its own line in **SF Mono** above four rows of 5-character space-separated groups (4, 4, 4, and 2 groups).

Decode rules:

- **QR scan:** Strict BIP-350 decode. Rejects whitespace, hyphens, invalid characters, and mixed case.
- **Manual text entry:** Strips ASCII whitespace and hyphens (`-`), normalizes ASCII case, then runs strict BIP-350 decode.
- **Pre-KDF validation:** A failed Bech32m checksum rejects before Argon2id runs.

## Passphrase normalization and bounds

Normalize passphrases to Unicode **NFC** (`precomposedStringWithCanonicalMapping`) and encode as UTF-8 bytes (`passphrase_bytes`). Preserve all whitespace verbatim.

- **Creation:** At least 12 characters (with at least one non-whitespace character), at most 4,096 UTF-8 bytes; confirmation is compared after NFC normalization.
- **Verification and recovery:** Any non-empty passphrase up to 4,096 UTF-8 bytes.

## Deterministic key derivation

1. **Domain-separated Argon2id salt (16 bytes):**

   ```text
   salt = SHA256(ASCII("PSREC1-SALT") || header4 || paper_seed)[0:16]
   ```

2. **Argon2id stretching (version `0x13`, empty secret, empty associated data):**

   ```text
   stretched = Argon2id(
       password: passphrase_bytes,
       salt:     salt,
       time:     3,
       memory:   65536,  // KiB (64 MiB)
       threads:  4,
       keyLen:   32
   )
   ```

   The iOS app calls Go's `golang.org/x/crypto/argon2.IDKey` via the stateless C export `ps_argon2id_derive` in `mobile/cbridge/include/pocketsigner.h`:

   ```c
   int ps_argon2id_derive(
       const uint8_t* passphrase, int passphrase_len,
       const uint8_t* salt, int salt_len,
       uint32_t time_cost, uint32_t memory_kib, uint8_t threads,
       uint8_t* out_key, int out_key_len,
       char** err_out
   );
   ```

   `ps_argon2id_derive` validates `passphrase != NULL && 1 <= passphrase_len <= 4096`, `salt != NULL && salt_len == 16`, `out_key != NULL && out_key_len == 32`, and exact v1 parameters (`time_cost == 3`, `memory_kib == 65536`, `threads == 4`). It zeroes `out_key` on any error path and omits secret material from `*err_out`. Derivations execute serially so overlapping calls never allocate concurrent 64 MiB Argon2id instances.

3. **HKDF-SHA512 Extract (fixed salt independent of IKM per RFC 5869 §3.4):**

   ```text
   prk = HKDF-SHA512-Extract(
       salt: ASCII("PSREC1-HKDF-V1"),
       ikm:  stretched || paper_seed
   )
   ```

4. **ML-DSA-87 seed (32 bytes):**

   ```text
   mldsa87_seed = HKDF-SHA512-Expand(prk, info: ASCII("PSREC1-MLDSA87-SEED"), len: 32)
   ```

   Reconstruct with `MLDSA87.PrivateKey(seedRepresentation: mldsa87_seed, publicKey: nil)` in Swift CryptoKit (or `mldsa.NewPrivateKey(mldsa.MLDSA87(), mldsa87_seed)` in Go).

5. **NIST P-384 private scalar (48 bytes, uniform counter rejection):**

   For `counter = 0..255` (`uint8`):

   ```text
   cand = HKDF-SHA512-Expand(prk, info: ASCII("PSREC1-P384-SCALAR") || uint8(counter), len: 48)
   ```

   Accept the first 48-byte big-endian unsigned integer satisfying `1 <= cand < n_P384`, where:

   ```text
   n_P384 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
   ```

   If all 256 counters fail, abort with an error. Reconstruct with `P384.Signing.PrivateKey(rawRepresentation: p384_scalar)` in Swift CryptoKit (or `ecdsa.ParseRawPrivateKey(elliptic.P384(), p384_scalar)` in Go).

6. **OpenSSH wire public key blob and `pubkey_check`:**

   Construct the 2,717-byte `ssh-mldsa87-p384` wire public key matching `internal/crypto/mldsa87_p384.go` (RFC 4251 `sshString(x) = uint32_be(len(x)) || x`):

   ```text
   innerPub    = mldsa87Pub (2592 bytes) || uint32_be(97) || p384SEC1Uncompressed (97 bytes)   // 2693 bytes
   pubKeyBlob  = sshString("ssh-mldsa87-p384") || sshString(innerPub)                        // 2717 bytes
   digest      = SHA256(pubKeyBlob)                                                          // 32 bytes
   fingerprint = "SHA256:" + base64_std_no_padding(digest)
   ```

   - **On creation:** Set `payload[4:8] = digest[0:4]`.
   - **On decode:** Require constant-time equality `digest[0:4] == payload[4:8]`. `pubkey_check` is a 32-bit input consistency check; setup verification and test drills additionally require exact 256-bit `fingerprint` equality.

## Canonical golden test vector

Verified by `go test ./internal/crypto` (`internal/crypto/paper_recovery_vector_test.go`) and `./scripts/test-paper-recovery-bridge.sh` (Swift → C `ps_argon2id_derive` → Go `VerifySignature`):

| Field | Value |
| :--- | :--- |
| `paper_seed` (32 B hex) | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| `passphrase` (UTF-8 NFC) | `correct horse battery staple` |
| `header4` (4 B hex) | `01031004` |
| `salt` (16 B hex) | `95f756a130e8dfe2e3c6387db7d3ef81` |
| `stretched` (32 B hex) | `6bb2085a9ea8a1513fa946f5c54368cfe5030932a663d9fbcc8829f4f86ae299` |
| `mldsa87_seed` (32 B hex) | `1c7fe8931386f6a0254e2e8495d6059eb5bea956c6529b1d564a6e9c4101b5d5` |
| `p384_scalar` (48 B hex) | `7de44575f8bab6abe6a62889d62c7d903e0fac779f5180a97a89aca966eac38f22515b115cb3f6e48bcb689c0b399a44` |
| `p384_counter` | `0` |
| `pubkey_check` (4 B hex) | `0d1c5317` |
| `len(pubKeyBlob)` | `2717` bytes |
| `SHA256(pubKeyBlob)` (hex) | `0d1c53178d208ffcb39c4456fa5f898ae896683918133a64409d6d1c35549858` |
| `fingerprint` | `SHA256:DRxTF40gj/yznERW+l+JiuiWaDkYEzpkQJ1tHDVUmFg` |
| `PSREC1` (76 chars) | `PSREC1QYP3QPQDR3F3WQQPQGPSGPGXQUYQJZSTPSXSURCSZYFPX9Q4ZCT3SXG6RVWP68SLXZ68QW` |

Printed fallback layout:

```text
PSREC1
QYP3Q PQDR3 F3WQQ PQGPS
GPGXQ UYQJZ STPSX SURCS
ZYFPX 9Q4ZC T3SXG 6RVWP
68SLX Z68QW
```

## Local storage files and limits

| Artifact | Path / Store | Backup & Protection | Limit / Scope |
| :--- | :--- | :--- | :--- |
| Recovered private key material | iOS Keychain (`IOSKeychainVault`) | `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + `.biometryCurrentSet`; never `kSecAttrSynchronizable` | Max 1 active recovered paper key per device |
| Authoritative recovery provenance | `Application Support/PocketSigner/key-provenance.json` | `isExcludedFromBackup = true`; `completeUntilFirstUserAuthentication`; `O_RDONLY \| O_NOFOLLOW` fail-closed | Tracks `importing`, `active`, `wiping` lifecycle states |
| Off-device backup references | `Application Support/PocketSigner/paper-backups.json` | `isExcludedFromBackup = true`; `completeUntilFirstUserAuthentication` | Public-only (`PaperBackupRecord`); excluded from `core.listKeys()` and `ssh-agent` |
| Per-host synced fingerprints | `Application Support/PocketSigner/host-sync-fingerprints.json` | `isExcludedFromBackup = true`; `completeUntilFirstUserAuthentication` | Tracks synced key-fingerprint sets per paired host |

Buffer clearing: `memset_s` (`zeroize`) in Swift and `clear(...)` in Go on application-owned mutable buffers (`passphrase_bytes`, `salt`, `stretched`, HKDF intermediates, `mldsa87_seed`, `p384_scalar`, `SwiftKeyMaterial`). For security trade-offs and Swift-to-Go trust boundaries, see [Security model](../explanation/security-model.md).
