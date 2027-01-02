# iOS Offline Paper Recovery Key (`PSREC1`) Design

**Date:** 2027-01-01
**Status:** Revised after Codex (`gpt-6.3-astra`) review (pending approval)
**Branch:** `wip/ios-paper-recovery`

## Intent & Why

Pocket Signer's primary backup recommendation is enrolling a second independent hardware device (such as an iPad running Pocket Signer or a YubiKey 5C PIV P-384). That leaves a gap for people who only own one Apple device, want post-quantum `ssh-mldsa87-p384` on their break-glass backup too, or want a non-electronic backup in a physical safe that survives losing all daily electronics at once.

Without a good first-party answer, users reach for laptop-generated OpenSSH software CA PEMs (~7.5 KB for `ssh-mldsa87-p384`, legacy `bcrypt_pbkdf` + unauthenticated `aes256-ctr`) that put long-lived CA private keys back onto development machines and fail at being printable or scannable.

Pocket Signer solves this **entirely inside the iOS/iPadOS app**: generate a 32-byte random `paper_seed`, deterministically derive a dedicated `ssh-mldsa87-p384` recovery keypair from `(paper_seed, passphrase)` via Argon2id + HKDF-SHA512, encode the 40-byte payload as a 76-character **Bech32m (BIP-350)** string (`PSREC1...`) inside a chunky Version 5-Q QR code on a single archival-quality printed page (`595 × 792 pt`), require live QR scan-back + passphrase verification before saving the public key, keep zero intentional persistence of private key material on the originating phone, and let a replacement iPhone/iPad scan it back in behind Face ID/Touch ID with durable, fail-closed **"Here Be Dragons"** warnings until wiped.

## Goals, Non-Goals, and Anti-Goals

### Goals
- Create an independent `ssh-mldsa87-p384` offline paper recovery key entirely on iOS/iPadOS (never touching macOS/Linux laptops).
- Bind the printed sheet's 256-bit `paper_seed` to a user passphrase via **Argon2id** (RFC 9106 memory-constrained profile: `64 MiB`, `t=3`, `p=4`) + **HKDF-SHA512**, so a stolen sheet or retained printer job still forces Argon2id + ML-DSA-87/P-384 keygen per passphrase guess.
- Print a calm, B&W-laser-safe single-page archival sheet (`595 × 792 pt`, fitting both US Letter and A4) via SwiftUI `ImageRenderer` → vector PDF: Version 5-Q QR (`37 × 37` modules, ≥4-module quiet zone) + 76-character **Bech32m** fallback in **SF Mono** (eliminating `0/O`, `1/I/L`, and `8/B` homoglyphs, with instant BCH checksum typo detection) + local & UTC timestamps + full `SHA256:...` fingerprint + blank handwritten passphrase-location line + clear emergency instructions covering both direct-key and CA recovery.
- Enforce a **printed QR scan-back + passphrase verification step** before completing setup, while explicitly distinguishing **Sheet Verified** from **Enrollment Tested**.
- Retain only a local, non-iCloud-synced public-key reference in the app (`Paper Backup (Off-Device)`) so the user can copy direct-key or `cert-authority` enrollment lines and run test drills anytime.
- Recover on a replacement iPhone/iPad (limited to **one active recovered paper key at a time** in v1) into `Keychain (Device-Only)` behind biometrics, backed by **authoritative, fail-closed recovery provenance** that drives red **"Here Be Dragons"** warnings across iPhone and iPad UI and a serialized, confirmed **Wipe Recovery Key** flow.
- Document the `PSREC1` format in a standalone 1-page spec (`docs/paper-recovery.md`) verified by real cross-language Go + Swift golden vectors.

### Non-Goals
- **No host CLI recovery commands (`pocket-signer`):** The macOS/Linux CLI never generates, encrypts, decrypts, or signs with long-lived software CA keys. CLI-first users already have OpenSSH (`ssh-keygen` + `ssh-add`) or a YubiKey.
- **No iCloud / cloud backup of keys (public or private):** Zero iCloud sync preserves deniability and keeps the storage boundary simple. Scanning the paper deterministically re-derives the exact `ssh-mldsa87-p384` public key.
- **No export of existing Secure Enclave keys:** Secure Enclave keys remain non-exportable; the paper recovery key is always a separate, independently enrolled backup key/CA.
- **No passphrase-less paper mode or hand-transcription creation in v1:** Setup always produces a printed QR sheet rather than asking users to hand-write codes.
- **No non-PQ algorithms in v1:** Targets `ssh-mldsa87-p384` (iOS 26+ CryptoKit `MLDSA87` + `P384`). The binary format reserves an algorithm byte for future expansion.

### Anti-Goals (Failure Modes to Prevent)
- Persisting recovery private key material to disk/Keychain during creation or test drills, or leaving derived private keys alive across idle confirmation screens or app backgrounding.
- Allowing lost `UserDefaults` or an interrupted import/wipe to silently suppress dragons warnings or strand an orphaned Keychain/metadata entry.
- Advertising an offline (public-only) paper recovery key to `pocket-signer agent` / `ssh-add -l`.
- Leaking a scanned recovery code into the Mac pairing text box if a user accidentally scans a paper backup inside the pairing scanner.
- Misrepresenting an unencrypted PDF or framework-managed memory as stronger than it actually is.

## Constraints & Honest Trust Boundaries

- **Platform:** `ssh-mldsa87-p384` software reconstruction and signing require iOS 26+ (`CryptoKit.MLDSA87`), matching `SwiftNativeSigner` in `ios/Packages/PocketSignerKit/Sources/PocketSignerKit/KeychainVault.swift`.
- **OpenSSH compatibility:** `ssh-mldsa87-p384` requires **OpenSSH 10.7+** on both client and target servers (for example, macOS ships `/usr/bin/ssh` 10.6p1 while Homebrew provides OpenSSH 10.7p2). Both the UI and printed sheet call this out explicitly.
- **Secure Enclave import limit:** Apple's Secure Enclave only generates keys internally and cannot import external seeds/scalars. A recovered key therefore lives in `Keychain (Device-Only)` (`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + `.biometryCurrentSet`, never `kSecAttrSynchronizable`).
- **Zero new dependencies:** `PocketSignerKit` remains dependency-free (`Package.swift`). Go already links `golang.org/x/crypto/argon2` (`golang.org/x/crypto v0.59.0`) into the tagged `mobile/cbridge` build.
- **Swift-to-Go boundary (accurate scope):**
  - Raw `paper_seed` and derived `ssh-mldsa87-p384` private key bytes stay strictly inside Swift/CryptoKit.
  - The normalized `passphrase` bytes, 16-byte domain-separated salt, and 32-byte Argon2id output intermediate cross into Go via `ps_argon2id_derive` inside the same process address space. Go therefore participates in trusted recovery secret handling; `golang.org/x/crypto/argon2` also allocates internal Go working memory that is not explicitly wiped before GC.
- **Auditable memory-handling guarantees (no absolute erasure claims):**
  - No intentional persistence of recovery private keys during creation or test drills.
  - Explicit zeroization (`zeroize(&data)` using `memset_s` in Swift; `clear(...)` in Go) of all application-owned mutable sensitive buffers (`passphrase` bytes, Argon2id output, HKDF intermediates, ML-DSA-87 seed, P-384 scalar, encoded `SwiftKeyMaterial`).
  - Shortest practical lifetime for immutable and framework-owned representations (SwiftUI `String`, CryptoKit key objects, CoreImage QR inputs, PDF data, `UIPrintInteractionController`, `UIActivityViewController`).
  - Explicit cleanup on cancel, error, backgrounding, screen lock, and interrupted presentation; privacy cover over sensitive recovery screens when `scenePhase != .active` so UIKit app-switcher snapshots never capture secrets.
  - Zero secret-bearing logs, analytics, approval history, or state restoration.

## Approaches Considered

Three options were evaluated (dropping `bcrypt_pbkdf`, unencrypted paper seeds, and 7.5 KB OpenSSH PEMs):

1. **Approach 1 (Selected): Compact 40-byte `PSREC1` derived-seed payload — Argon2id via `mobile/cbridge` + CryptoKit HKDF-SHA512, encoded with Bech32m (BIP-350).**
   - Stores a 32-byte random `paper_seed` + 4-byte header + 4-byte public-key check (40 bytes = 64 5-bit Bech32m data chars + 6-char BCH checksum + `PSREC1` HRP/separator = **76 chars**). Uses `golang.org/x/crypto/argon2` (maintained by the Go team, already linked in `mobile/cbridge`) behind one stateless C-bridge export (`ps_argon2id_derive`), while Swift owns HKDF-SHA512 expansion, key reconstruction, and signing.
   - Trade-off: Adds one stateless KDF export to `mobile/cbridge`, requires a 1-page deterministic derivation spec, and ties a sheet's keypair to its passphrase (changing the passphrase means creating a new backup). Gains zero new Swift or Go dependencies, a chunky Version 5-Q QR code (`37 × 37` modules), homoglyph-free Bech32m fallback with instant checksum validation before Argon2id runs, and Swift-owned seed/key isolation.
2. **Approach 2: Same `PSREC1` format — pure Swift with a third-party Argon2id SPM package (e.g. `mimiclone/argon2-swift` or C `phc-winner-argon2`).**
   - Avoids touching `mobile/cbridge` and runs Argon2id directly in `swift test`.
   - Rejected because it adds a third-party dependency to `PocketSignerKit` when the Go team's `golang.org/x/crypto/argon2` is already linked into the app binary.
3. **Approach 3: Standard `age-encryption.org/v1` (`scrypt`) container over the 80-byte raw `[seed || scalar]`.**
   - Provides off-the-shelf `age -d` compatibility.
   - Rejected because it uses `scrypt` instead of Argon2id, produces a much denser QR (~350+ chars ASCII-armored), and adds a new dependency.

## Design

### 1. `PSREC1` Payload & Deterministic Key Derivation

All slice intervals below are **half-open** (`[start:end)`), all multi-byte integers are **big-endian**, and all ASCII domain strings contain **no NUL terminator**.

#### Binary Payload Layout (40 bytes exact for v1 `ssh-mldsa87-p384`)

| Slice | Length | Field | v1 Value / Decode Rule |
| :--- | :--- | :--- | :--- |
| `[0:1]` | `1` | `algorithm` | `0x01` = `ssh-mldsa87-p384` (reject any other value) |
| `[1:2]` | `1` | `argon2_time` | `uint8`, must be `3` in v1 |
| `[2:3]` | `1` | `argon2_mem_log2_kib` | `uint8`, must be `16` ($2^{16}$ KiB = 64 MiB) in v1 |
| `[3:4]` | `1` | `argon2_threads` | `uint8`, must be `4` (RFC 9106 §4 memory-constrained profile) in v1 |
| `[4:8]` | `4` | `pubkey_check` | First 4 bytes of `SHA256(publicKeyBlob)` |
| `[8:40]` | `32` | `paper_seed` | 32 random bytes from `SecRandomCopyBytes` (fail if status ≠ `errSecSuccess`) |

**Strict v1 resource-limit rule:** Locking v1 decoding to the exact profile the creator emits (`64 MiB`, `t=3`, `p=4`) prevents an untrusted checksum-valid QR code from forcing larger memory/CPU allocations on iOS. Future profiles can be introduced via a new HRP (`psrec2`) or a new spec version. Benchmark latency on physical supported hardware during implementation (no unmeasured timing assumptions).

#### Bech32m Encoding (BIP-350)

- Convert the 40 payload bytes (`320 bits = 64 × 5 bits`, zero trailing padding bits) into 64 5-bit unsigned values (big-endian bit order).
- Compute the 6-character **BIP-350 Bech32m** checksum (`BECH32M_CONST = 0x2bc830a3`) using the **lowercase** HRP `"psrec"`, separator `"1"`, and alphabet `qpzry9x8gf2tvdw0s3jn54khce6mua7l`.
- Uppercase the complete 76-character result for QR encoding and printing:
  - Prefix: `PSREC1` (`5` HRP + `1` separator; `1` is strictly the Bech32m separator, not a version field — a future incompatible format uses a new HRP such as `psrec2`).
  - Body + checksum: `70` characters from `QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L` (excludes `1`, `B`, `I`, and `O`, eliminating `0/O`, `1/I/L`, and `8/B` confusion).
  - Total: **76 characters**, 100% within the QR Alphanumeric set (`0-9`, `A-Z`).
- **Decode policy (strict QR vs forgiving manual entry):**
  - **QR scan decode:** Strict BIP-350 — rejects whitespace, hyphens, invalid characters, and mixed case.
  - **Manual text entry decode:** Application-level normalization strips ASCII whitespace and hyphens (`-`), converts to uppercase, then runs strict BIP-350 decoding (the text input disables autocorrection and autocapitalization).
  - A failed Bech32m checksum rejects **before** Argon2id runs and reports *"Typo in recovery code — check the characters and try again"*.

#### Deterministic Key Derivation

Let `header4 = payload[0:4]` and `paper_seed = payload[8:40]`.

1. **Passphrase normalization:** Normalize the user passphrase to Unicode **NFC** (`precomposedStringWithCanonicalMapping`) and UTF-8 encode into `passphrase_bytes`. **Preserve whitespace verbatim** (never trim passphrases).
   - Creation requires at least **12 characters** (not all whitespace), recommends a unique password-manager-generated passphrase stored independently of the phone, and compares confirmation **after** NFC normalization.
   - Verification and recovery accept any non-empty passphrase.
2. **Domain-separated Argon2id salt (16 bytes, computed in Swift):**
   ```text
   salt = SHA256(ASCII("PSREC1-SALT") || header4 || paper_seed)[0:16]
   ```
3. **Argon2id stretching (Argon2id version `0x13`, empty secret, empty associated data, via `ps_argon2id_derive`):**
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
   Derivations are serialized on a dedicated actor/queue so overlapping scans or retries can never allocate concurrent 64 MiB Argon2id instances.
4. **HKDF-SHA512 Extract (in Swift CryptoKit — fixed salt independent of IKM per RFC 5869 §3.4):**
   ```text
   prk = HKDF-SHA512-Extract(
       salt: ASCII("PSREC1-HKDF-V1"),
       ikm:  stretched || paper_seed
   )
   ```
5. **ML-DSA-87 seed (32 bytes):**
   ```text
   mldsa87_seed = HKDF-SHA512-Expand(prk, info: ASCII("PSREC1-MLDSA87-SEED"), len: 32)
   ```
   Reconstruct via `try MLDSA87.PrivateKey(seedRepresentation: mldsa87_seed, publicKey: nil)` (matching `KeychainVault.swift:727`).
6. **NIST P-384 private scalar (48 bytes, uniform counter rejection):**
   For `counter = 0..255` (`uint8`):
   ```text
   cand = HKDF-SHA512-Expand(prk, info: ASCII("PSREC1-P384-SCALAR") || uint8(counter), len: 48)
   ```
   Accept the first 48-byte big-endian `cand` satisfying `1 <= cand < n_P384`, where:
   `n_P384 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973`.
   Checked with plain big-endian 48-byte comparison (no BigInt needed; fails with an explicit error if all 256 counters are rejected). Reconstruct via `try P384.Signing.PrivateKey(rawRepresentation: p384_scalar)`.
7. **OpenSSH wire public key & `pubkey_check`:**
   Construct `pubKeyBlob` (2,717 bytes total, matching `internal/crypto/mldsa87_p384.go`):
   - `innerPub` (2,693 bytes) = `mldsa87Pub (2,592 bytes) || uint32_be(97) || p384SEC1Uncompressed (97 bytes)`
   - `pubKeyBlob` (2,717 bytes) = `sshString("ssh-mldsa87-p384") || sshString(innerPub)`
   - `digest = SHA256(pubKeyBlob)` (32 bytes)
   - `fingerprint = "SHA256:" + base64_std_no_padding(digest)`
   - On **creation**: set `payload[4:8] = digest[0:4]`.
   - On **decode**: require constant-time equality `digest[0:4] == payload[4:8]`. `pubkey_check` is a **short input consistency check** (catching wrong passphrases or unchecksummed corruption); during setup verification and test drills, the app additionally requires full 256-bit `fingerprint == expectedFingerprint` equality. On emergency recovery, the full fingerprint printed on the sheet is a visual comparison reference rather than independent proof of sheet origin.

### 2. Stateless C-Bridge KDF (`mobile/cbridge`)

Add one stateless export to `mobile/cbridge` and `mobile/cbridge/include/pocketsigner.h`:

```c
// Derives a 32-byte key using Argon2id v0x13 (golang.org/x/crypto/argon2).
// Always zeroes out_key on failure when out_key != NULL && out_key_len > 0.
// Returns 0 on success, -1 on error (with *err_out allocated and freed via ps_free_string).
int ps_argon2id_derive(
    const uint8_t* passphrase, int passphrase_len,
    const uint8_t* salt, int salt_len,
    uint32_t time_cost, uint32_t memory_kib, uint8_t threads,
    uint8_t* out_key, int out_key_len,
    char** err_out
);
```

Implementation requirements:
- Validate non-null pointers and lengths before any allocation (`passphrase != NULL && passphrase_len > 0 && passphrase_len <= 4096`, `salt != NULL && salt_len == 16`, `out_key != NULL && out_key_len == 32`).
- Enforce exact v1 Argon2id bounds (`time_cost == 3`, `memory_kib == 65536`, `threads == 4`).
- Zero `out_key` on any error path.
- Copy `passphrase` and `salt` via `copyCBytes` (never convert `passphrase` to a C string or Go `string`), call `argon2.IDKey`, copy 32 bytes into `out_key`, and `defer clear(...)` both Go slices.
- Never include secret material in `*err_out`.
- Exposed on `PocketSignerCoreProtocol` in `PocketSignerKit`:
  ```swift
  func deriveArgon2idKey(
      passphrase: Data,
      salt: Data,
      time: UInt32,
      memoryKiB: UInt32,
      threads: UInt8
  ) async throws -> Data
  ```
- Runs on a dedicated serial queue (never the main actor and never concurrently with another Argon2id call).

### 3. Authoritative Provenance, Storage, and Lifecycle Reconciliation

#### a) Separate Storage Backend from Key Provenance
Keep `KeyStorageBackend` strictly for storage location (`.secureEnclave` vs `.keychainDeviceOnly`), and add an orthogonal **`KeyProvenance`**:

```swift
public enum KeyProvenance: String, Codable, Sendable, Equatable {
    case generated = "generated"
    case paperRecovery = "paper_recovery"
}
```

- **Authoritative local store (`KeyProvenanceStoreProtocol`):** Persisted atomically in `Application Support/PocketSigner/key-provenance.json` (`isExcludedFromBackup = true`, `FileProtectionType.completeUntilFirstUserAuthentication`), tracking every active recovery key's `keyID`, `fingerprint`, and lifecycle state (`importing`, `active`, `wiping`).
- **Secondary cross-check inside `SwiftKeyMaterial`:** Add optional `provenance: KeyProvenance?` (defaulting to `.generated` for pre-existing records; `.paperRecovery` for recovered keys). During signing in `SwiftNativeSigner.sign(...)`, assert that `SwiftKeyMaterial.provenance` matches the caller's expected provenance — failing closed if they disagree.
- **Fail-closed UI rule:** If `key-provenance.json` fails to load or is corrupt on bootstrap, `AppState` enters a loud warning state (`provenanceLoadError != nil`) and refuses to treat keys with unknown provenance as ordinary generated keys until resolved.
- **Single active recovery key limit (v1):** At most **one** recovered paper key may be active on the device at a time.
- **Unified lookup:** Both `KeysView`, `ApproveContentView`, and `WideDashboardView` resolve provenance and storage backend through a single helper on `AppState` keyed by `keyID` (with fallback match by `fingerprint`), eliminating the independent fallback in `ApproveContentView`.

#### b) Crash-Safe Import & Wipe Ordering (Using `registerKeyMetadata`)
Because `RegisterRawPublicKey` generates a random `keyID` internally, recovery import uses the existing **`core.registerKeyMetadata`** API, which accepts a caller-supplied `keyID` and validates the SSH public key blob:

**Import sequence:**
1. Preflight Keychain/biometric readiness (`LAContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` and passcode check); reject with actionable guidance if unavailable.
2. Reject if an active recovery key already exists on the device, or if any active key already has the same `fingerprint` (if an existing recovery key is broken/missing its Keychain item, offer **"Clean Up Broken Recovery Key"** first).
3. Generate `keyID = UUID().uuidString` in Swift and construct `PublicKeyInfo(id: keyID, label: validatedLabel, algorithm: "ssh-mldsa87-p384", publicKeyBlob: pubKeyBlob, fingerprint: fingerprint)`.
4. Write `importing` record `{keyID, fingerprint, state: .importing}` to `key-provenance.json` (atomic fsync/write).
5. Derive private key, encode `SwiftKeyMaterial(algorithm: .mldsa87P384, backend: .keychainDeviceOnly, provenance: .paperRecovery, ...)`, store in `IOSKeychainVault` under `keyID`, and immediately zeroize all buffers.
6. Register public metadata in Go via `core.registerKeyMetadata(keyInfo)`. On failure: delete Keychain item, remove `importing` provenance record, and surface the error.
7. Set `backendStore.setBackend(.keychainDeviceOnly, for: keyID)` and atomically transition `key-provenance.json` to `state: .active`.
8. Enqueue serialized key sync to all paired hosts.

**Wipe sequence (used by ALL deletion paths — banner, swipe, row menu, iPad):**
1. Atomically transition `key-provenance.json` entry to `state: .wiping`.
2. Delete Keychain secret (`vault.deleteSecret(keyID:)` — idempotent if `errSecItemNotFound`).
3. Delete Go key metadata (`core.deleteKeyMetadata(keyID:)` — idempotent if not found) and remove `backendStore` entry.
4. Remove `key-provenance.json` entry only after both local deletions succeed.
5. Enqueue serialized sync to every paired host, tracking **per-host sync confirmation** (by synced fingerprint set, not merely key count!). Any offline or failed host remains listed in a non-blocking **"Hosts Still Need Sync"** banner with a **Retry Sync** button, and the UI clearly notes that local wipe removes the key from the phone and paired Macs' agents while remote servers continue trusting the public key until removed from `authorized_keys` / `TrustedUserCAKeys`.

**Startup reconciliation (`AppState.bootstrap()`):**
- `importing` record left over from a crash → clean up both Keychain item and Go metadata, then clear the provenance record and surface a notice to retry recovery.
- `wiping` record left over from a crash → automatically finish steps 2–5 above.
- `active` recovery key whose Keychain item is missing/invalidated (e.g., biometrics changed or passcode removed) or whose Go metadata is missing → keep the loud warning banner visible in a **"Recovery Key Broken — Clean Up"** state so the user can wipe the stale registration and re-import cleanly.

#### c) Public-Only Off-Device Backup Store (`PaperBackupStore`)
Off-device paper backup references live in `Application Support/PocketSigner/paper-backups.json` (`isExcludedFromBackup = true`, `FileProtectionType.completeUntilFirstUserAuthentication`), completely separate from `core.listKeys()` so offline paper keys are never synced to paired Macs or advertised by `ssh-agent`:

```swift
public struct PaperBackupRecord: Codable, Sendable, Equatable, Identifiable {
    public let id: String            // UUID
    public var label: String         // validated: trimmed, no CR/LF, max 64 chars
    public let algorithm: String     // "ssh-mldsa87-p384"
    public let publicKeyBlob: Data   // 2,717-byte OpenSSH wire blob
    public let fingerprint: String   // "SHA256:..."
    public let createdAt: Date
    public var lastVerifiedAt: Date
}
```

- Shared label validator (trimmed non-empty, no `\r`/`\n`, max 64 characters) enforced across creation, recovery, renaming, printing, and `authorizedKeyLine` export.

### 4. Printed Recovery Sheet (`595 × 792 pt`, SwiftUI `ImageRenderer`)

Rendered on a single **`595 × 792 pt`** canvas (the safe intersection of US Letter `612 × 792 pt` and A4 `595 × 842 pt`, with 36 pt margins) via SwiftUI `ImageRenderer` directly into a vector `CGContext` PDF:

- **Visual design:** Calm, archival B&W-laser-first Swiss-grid layout — high-contrast black ink on white, hairline rules, generous whitespace, never relying on color to convey hierarchy.
- **Header:** `checkmark.seal.text.page` + **Pocket Signer — Offline Paper Recovery Key** + `PSREC1` tag on the right.
- **Identity block:**
  - **Label** (single line, max 64 chars, clean truncation/wrap handling)
  - **Algorithm:** `ssh-mldsa87-p384` (ML-DSA-87 + NIST P-384; requires OpenSSH 10.7+)
  - **Created (Local):** Full local date & time with timezone abbreviation/offset (e.g. `2027-01-01 16:10 PST (UTC-08:00)`)
  - **Created (UTC):** ISO-8601 UTC date & time (e.g. `2027-01-02 00:10 UTC`)
  - **Fingerprint:** Full `SHA256:...` in `SF Mono` sized to fit cleanly on one line
  - **Handwritten reminder box:** Blank ruled line labeled *"Passphrase stored in: ______________________________________"* (explicitly noting: *never write the passphrase itself here*).
- **Centerpiece QR + fallback:**
  - **Version 5-Q QR code** (`37 × 37` modules, Level Q codeword error correction) rendered with an explicit **≥4-module quiet zone**, integer nearest-neighbor scaling (`.interpolation(.none)`), pure black `#000000` on `#FFFFFF`, physical size ≥`172 pt` (~2.4", >1.1 mm per module).
  - Directly beneath, rendered in **SF Mono** (slashed zero) with generous line spacing: `PSREC1` on its own header line, followed by the 70 Bech32m body+checksum characters in 5-character space-separated groups (zero `1`, `B`, `I`, or `O` anywhere in the 4 body rows).
- **Calm numbered "On a Bad Day" checklist:**
  1. Install Pocket Signer on a replacement iPhone/iPad (iOS 26+) → **Keys** → **Recover from Paper Backup**.
  2. Scan the QR code above and enter your recovery passphrase (verify the fingerprint matches).
  3. Pair your Mac. *(If your Mac still associates this key with a lost phone, run `pocket-signer devices list` and `pocket-signer devices revoke <old-id>` first.)*
  4. Regain access: for direct-key login use `ssh` (OpenSSH 10.7+); for a CA enrollment run `pocket-signer cert mint --ca <fingerprint> --principals <user>`. Enroll a **new** Secure Enclave key on your servers and test it before removing old keys.
  5. Tap **Wipe Recovery Key** in Pocket Signer once done. *(If this sheet is ever exposed, remove its public key from every server's `authorized_keys` / `TrustedUserCAKeys`.)*

### 5. User Flows, Icons, and iOS Integration Hardening

#### Badges & Icons
- **Off-device verified backup (`PaperBackupRecord`):** **`checkmark.seal.text.page`** in **orange**, badged `Paper Backup (Off-Device)` with status note `Sheet Verified — Enroll & Test`.
- **Active loaded recovery key (`KeyProvenance.paperRecovery`):** **`checkmark.seal.text.page`** in **red**, badged `Paper Recovery (Temp)`, paired with persistent red `exclamationmark.triangle.fill` **"Here Be Dragons"** banners at the top of **KeysView**, **ApproveView**, and iPad **WideDashboardView** plus a red warning strip on any **ApprovalCard** targeting that key.

#### Flow A: Create, Print, and Verify Paper Recovery Key
Entry points: **Keys** `+` menu (both `KeysView` and iPad `WideDashboardView`):
- **New Signing Key**
- **Create Paper Recovery Key…** (iOS 26+)
- **Recover from Paper Backup…** (also in empty Keys states on iPhone & iPad)

Wizard steps:
1. **Preflight & Configure:** Check camera authorization upfront (so the user doesn't print first and discover camera is denied). Enter label, passphrase + confirmation (≥12 chars, compared post-NFC, never trimmed).
2. **Derive & Promptly Clear:** Generate 32-byte `paper_seed`, derive `ssh-mldsa87-p384` keypair, compute `pubKeyBlob`, `fingerprint`, and `pubkey_check`, build the 76-char Bech32m string and `595 × 792 pt` vector PDF, and **immediately zeroize all derived private key buffers and passphrase bytes** before presenting the Print step. Nothing is saved to disk yet.
3. **Print:** Displays the fingerprint and:
   - Primary button: **Print Recovery Sheet** (`UIPrintInteractionController`, AirPrint — with honest note that printer spoolers are outside the app's control and AirPrint TLS depends on printer/network configuration).
   - Opt-in secondary button (for enterprise/USB non-AirPrint printers): **Export Recovery Sheet PDF…** — presents an explicit warning alert (*"The PDF file itself is not PDF-encrypted — anyone with the file can see your fingerprint and paper seed (though deriving the key still requires your passphrase). Do not save to iCloud Drive, Photos, or cloud storage; send directly to your printer and delete the file after printing."*) before opening `UIActivityViewController`.
   - No raw text copy button during creation.
4. **Mandatory Scan-Back Verification:** User taps **Verify Printed Sheet**, scans the printed QR with the recovery scanner, and re-enters their passphrase. App decodes Bech32m (strict), derives keypair, verifies both `pubkey_check` and **full 256-bit `derivedFingerprint == expectedFingerprint`**, zeroizes buffers immediately, persists `PaperBackupRecord`, discards transient PDF/Bech32m state, and opens the **Enrollment Guide** screen showing:
   - Clear status: **Sheet Verified — Still Needs Server Enrollment & Drill**
   - One-tap copy for **Direct SSH Key** (`ssh-mldsa87-p384 AAAA... <label>`) AND **SSH User CA** (`restrict,pty,cert-authority,principals="<user>" ssh-mldsa87-p384 AAAA... <label>`).
   - Reminder to run a real recovery drill before relying on the backup and to use OpenSSH 10.7+.
   - Simulator-only (`#if targetEnvironment(simulator)`) paste input for automated/manual Simulator testing.

#### Flow B: Off-Device Paper Recovery Backups Section
Shown in both `KeysView` and iPad `WideDashboardView` when one or more `PaperBackupRecord` items exist:
- Orange `checkmark.seal.text.page` badge (`Paper Backup (Off-Device)`).
- Actions: **Copy Direct Key**, **Copy CA Line**, **Test Scan Backup…** (verifies full fingerprint match, updates `lastVerifiedAt`, never touches Keychain), **Remove Reference**.

#### Flow C: Recover from Paper Backup ("Lots of Dragons" Mode)
1. **Preflight:** Check passcode/biometrics and confirm no active recovery key is already loaded (or offer cleanup if broken).
2. **Scan / Enter + Passphrase:** Scan QR (strict Bech32m) or tap **Enter Code Manually** (forgiving whitespace/hyphen/case normalization + instant BCH checksum validation before Argon2id). Enter passphrase.
3. **Verify & Confirm (No Retained Private Key):** Derive keypair, verify `pubkey_check`, capture `fingerprint` and `publicKeyBlob`, and **immediately zeroize derived ML-DSA-87/P-384 private key buffers** before displaying the **Here Be Dragons Confirmation Screen** (showing the full `SHA256:...` fingerprint, red warning callout, editable label).
   - If the app backgrounds or device locks (`scenePhase != .active`), clear the transient wizard state immediately and require re-entry.
4. **Load:** On tapping **Load Recovery Key**, re-run the derivation under the serialized KDF actor, execute the crash-safe import sequence (Section 3b), zeroize all buffers, and display the persistent red dragons banners across Keys, Approve, and iPad `WideDashboardView`.
5. **Wipe:** Every delete entry point (dragons banner, swipe action, row menu, iPad) routes `.paperRecovery` keys to recovery-specific wipe copy (*"Wipe the temporary recovery key from this device? Your printed paper sheet remains valid until you remove its public key from every server."*) — never showing the generic *"It cannot be recovered"* alert from `ContentView.swift:77`.

#### Scanner, Deep-Link, and Backgrounding Hardening
- **Purpose-specific `QRScannerView`:** Parameterized by mode (`.pairing` vs `.paperRecovery`). Stops capture immediately upon accepting a valid candidate, clears captured text after handoff, supports explicit retry reset (fixing `lastScanned` suppression), and rejects non-matching QRs *before* populating any visible text box (so scanning a `PSREC1` sheet inside `MacsView` never displays the recovery code in the pairing field). Update `NSCameraUsageDescription` in `Info.plist`.
- **Wizard protection in `ContentView`:** While the paper creation or recovery wizard is active, incoming `pendingPairingURI` or approval deep links are queued rather than dismissing/replacing the wizard sheet.
- **App-switcher privacy:** Overlay an opaque blur/shield view over sensitive recovery wizard screens whenever `scenePhase != .active`.
- **Serialized per-host sync:** Serialize `SyncKeys` per host in `AppState`, track synced key-fingerprint sets rather than raw counts, and surface host ownership conflicts (`TestStoreRejectsCrossDeviceKeyHijacking`) with the exact `pocket-signer devices list` / `revoke` instructions.

### 6. Documentation & Long-Term Spec

- Add `docs/paper-recovery.md` containing:
  - Complete standalone `PSREC1` byte-level specification (offset table, half-open slices, exact ASCII domain labels, NFC normalization, Argon2id v0x13 params, HKDF-SHA512 construction, P-384 counter rejection, `pubkey_check`, BIP-350 Bech32m encoding, and the verified golden test vector).
  - Operational runbook: direct-key vs CA enrollment, OpenSSH 10.7+ requirement, recovery drills, cross-device `pocket-signer devices revoke` handling, wiping after recovery, and server-side revocation if paper is exposed.
- Update `README.md`'s *"Multi-Device & YubiKey Backup"* section to add iOS Paper Recovery alongside iPad and YubiKey 5C, and note that CLI-first users can use standard OpenSSH (`ssh-keygen` + `ssh-add`).

### 7. Testing Strategy

- **Go (`mobile/cbridge` & `internal/crypto`):**
  - `mobile/cbridge/cbridge_test.go`: Test real C archive export `ps_argon2id_derive` against an independently generated known-answer vector for the exact production profile (`64 MiB`, `t=3`, `p=4`, empty secret/AD), plus null-pointer, invalid-length, out-of-profile parameter rejection, and zero-on-error checks.
  - `internal/crypto/paper_recovery_vector_test.go`: Golden `PSREC1...` test vector verifying every intermediate (Bech32m decode, 40-byte payload, 16-byte salt, 32-byte Argon2id output, 32-byte ML-DSA-87 seed, 48-byte P-384 scalar, 2,717-byte OpenSSH public key blob, `pubkey_check`, and `SHA256:...` fingerprint) plus official BIP-350 Bech32m vectors (valid, wrong constant, mixed case, invalid length).
- **Swift (`PocketSignerKitTests` + real bridge integration test):**
  - Codec & derivation tests: official BIP-350 vectors, strict QR vs forgiving manual decode, Bech32m single-char/transposition error rejected *before* KDF runs, wrong passphrase fails `pubkey_check`, NFC normalization & preserved whitespace, P-384 counter-rejection boundary tests (`0`, `1`, `n-1`, `n`, leading-zero scalar, exhaustion error).
  - **Real cross-language bridge integration test:** An integration target/harness linking the real built `PocketSignerCore` library so Swift exercises the actual `ps_argon2id_derive` C export against the exact golden vector and signs a payload verified by Go (`VerifySignature`) and OpenSSH — not solely mocked via `InMemoryCoreBridge`.
  - Lifecycle & resilience tests: forced interruption after every write/delete step (proving startup reconciliation), corrupt/missing `key-provenance.json` fails closed, `SwiftKeyMaterial.provenance` mismatch rejected at sign time, duplicate/second recovery key rejected, invalidated Keychain item cleanup + re-import, serialized per-host sync with offline host retry, scanner mode isolation (rejects `PSREC1` in pairing mode), and PDF rendering verification (595 × 792 pt, ≥4-module QR quiet zone).
- **Manual / Hardware Acceptance (before release):**
  - Benchmark Argon2id `64 MiB / t=3 / p=4` on physical iPhone.
  - Print real sheet via AirPrint on Letter/A4, scan printed QR back in, test manual Bech32m entry, perform a full emergency recovery drill on a second iOS device (including direct login, `cert mint --ca`, `devices revoke` ownership conflict, new Secure Enclave enrollment, and wipe).

### 8. Left to the Builder

- Exact SwiftUI spacing, hairline rule widths, font point sizes, and padding inside the `595 × 792 pt` archival PDF sheet (preserving single-line fingerprint, ≥172 pt QR with ≥4-module quiet zone, and `SF Mono` 5-char Bech32m rows).
- Exact helper copy, accessibility labels, and VoiceOver announcements on the wizard, dragons banners, and PDF warning alert.
- Whether the manual recovery entry screen uses a single multi-line `TextEditor` or grouped input fields (with autocorrection/autocapitalization disabled and whitespace/hyphens/case normalized on parse).
