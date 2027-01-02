# Security model

Pocket Signer assumes your development machine may eventually run untrusted code (compromised dependencies, build scripts, or agents) and is designed so that a compromised host cannot exfiltrate long-lived private keys or trick you into blindly signing a different payload.

## Secure Enclave vs. Device-Only Keychain

- **Secure Enclave (`Secure Enclave` badge):** on iOS 26+ hardware supporting Secure Enclave ML-DSA-87 and SE P-384, `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` private keys stay inside hardware silicon and never enter host RAM, Go RAM, or Swift RAM.
- **Device-Only Keychain (`Keychain (Device-Only)` badge):** for compatibility keys (`ecdsa-sha2-nistp521`, `ssh-mldsa44-ed25519`) and Simulator or older-OS fallbacks, keys are stored in the iOS Keychain with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and `biometryCurrentSet`, and **never** `kSecAttrSynchronizable`.
  - Blocks iCloud Keychain syncing, device-backup exfiltration, and all dev-machine user-space key theft.
  - Key bytes exist briefly in iOS app memory during signing (explicitly zeroed immediately afterward) and would be exposed under a full iOS kernel or jailbroken-device compromise.

<figure class="ps-screenshot-single">
  <button type="button" class="ps-zoom-trigger" commandfor="zoom-security-keys" command="show-modal" aria-label="Enlarge Keys tab screenshot">
    <img
      src="../images/pocket-signer-keys.png"
      alt="Pocket Signer Keys tab on iPhone showing iPhone Primary (ssh-mldsa87-p384) and iPhone P-384 (ecdsa-sha2-nistp384) with green Secure Enclave badges, alongside iPhone Compat (ssh-mldsa44-ed25519) with an amber Keychain (Device-Only) badge."
      width="1260"
      height="2736"
      loading="lazy"
    />
  </button>
  <figcaption>Each key displays whether its private key resides in the hardware <strong>Secure Enclave</strong> or device-only biometric Keychain (click to enlarge).</figcaption>
  <dialog id="zoom-security-keys" class="ps-lightbox" closedby="any" aria-label="Full-size screenshot: Keys tab">
    <div class="ps-lightbox-frame">
      <button type="button" class="ps-lightbox-close" commandfor="zoom-security-keys" command="close">Close</button>
      <img
        src="../images/pocket-signer-keys.png"
        alt="Pocket Signer Keys tab on iPhone showing iPhone Primary (ssh-mldsa87-p384) and iPhone P-384 (ecdsa-sha2-nistp384) with green Secure Enclave badges, alongside iPhone Compat (ssh-mldsa44-ed25519) with an amber Keychain (Device-Only) badge."
        width="1260"
        height="2736"
        loading="lazy"
      />
    </div>
  </dialog>
</figure>

## Phone-verified payloads vs. untrusted host hints

Because the host requesting a signature is treated as untrusted, the phone never relies on host-supplied labels to describe what you are approving:

- The phone independently parses the raw bytes to be signed (`to_sign`) for standard OpenSSH formats:
  - **SSH login (`ssh_userauth`):** user, service, key algorithm, and session fingerprint.
  - **Git / SSH signatures (`ssh_sig`):** namespace (such as `git`), hash algorithm, and payload digest.
  - **SSH certificates (`ssh_certificate`):** certificate type, key ID, principals, serial number, extensions, critical options, and exact validity window.
  - **Compiled-in extensions:** specialized binary protocols compiled into the phone binary (never loaded dynamically from the host).
- The parser refuses trailing bytes and fails closed to **`unknown_raw`** on malformed or unrecognized input.
- Any advisory `client_hint` sent by the host is quarantined in a muted **"Mac hint (unverified)"** box separated from the **Phone-Verified Payload**.
- High-risk operations — unrecognized `unknown_raw` payloads, key fingerprint mismatches, revocations, or policy/scope violations — display a prominent red **HIGH-RISK SIGNING REQUEST** banner before Face ID can unlock the key.

<div class="ps-screenshots">
  <figure>
    <button type="button" class="ps-zoom-trigger" commandfor="zoom-security-approve" command="show-modal" aria-label="Enlarge verified Git commit signature screenshot">
      <img
        src="../images/pocket-signer-approve-git.png"
        alt="Pocket Signer Approve screen on iPhone showing a green PHONE-VERIFIED PAYLOAD card for Sign git commit/tag (SSHSIG) with namespace git, sha512 digest, ssh-mldsa87-p384 key fingerprint for iPhone Primary in Secure Enclave, and Reject and Approve buttons."
        width="1260"
        height="2736"
        loading="lazy"
      />
    </button>
    <figcaption>Verified Git commit signature (<code>ssh_sig</code>) (click to enlarge).</figcaption>
    <dialog id="zoom-security-approve" class="ps-lightbox" closedby="any" aria-label="Full-size screenshot: Verified Git commit signature">
      <div class="ps-lightbox-frame">
        <button type="button" class="ps-lightbox-close" commandfor="zoom-security-approve" command="close">Close</button>
        <img
          src="../images/pocket-signer-approve-git.png"
          alt="Pocket Signer Approve screen on iPhone showing a green PHONE-VERIFIED PAYLOAD card for Sign git commit/tag (SSHSIG) with namespace git, sha512 digest, ssh-mldsa87-p384 key fingerprint for iPhone Primary in Secure Enclave, and Reject and Approve buttons."
          width="1260"
          height="2736"
          loading="lazy"
        />
      </div>
    </dialog>
  </figure>
  <figure>
    <button type="button" class="ps-zoom-trigger" commandfor="zoom-security-warning" command="show-modal" aria-label="Enlarge high-risk unknown payload warning screenshot">
      <img
        src="../images/pocket-signer-warning.png"
        alt="Pocket Signer Approve screen on iPhone showing a red HIGH-RISK SIGNING REQUEST banner reading 'Unrecognized signing payload — verify before approving', above a red-bordered PHONE-VERIFIED PAYLOAD card titled 'Unknown signing payload' (unknown_raw, 33 bytes) with Reject and red Face ID Approve buttons."
        width="1260"
        height="2736"
        loading="lazy"
      />
    </button>
    <figcaption>Red warning banner for an unrecognized 33-byte payload (<code>unknown_raw</code>) (click to enlarge).</figcaption>
    <dialog id="zoom-security-warning" class="ps-lightbox" closedby="any" aria-label="Full-size screenshot: High-risk unknown payload warning">
      <div class="ps-lightbox-frame">
        <button type="button" class="ps-lightbox-close" commandfor="zoom-security-warning" command="close">Close</button>
        <img
          src="../images/pocket-signer-warning.png"
          alt="Pocket Signer Approve screen on iPhone showing a red HIGH-RISK SIGNING REQUEST banner reading 'Unrecognized signing payload — verify before approving', above a red-bordered PHONE-VERIFIED PAYLOAD card titled 'Unknown signing payload' (unknown_raw, 33 bytes) with Reject and red Face ID Approve buttons."
          width="1260"
          height="2736"
          loading="lazy"
        />
      </div>
    </dialog>
  </figure>
</div>

## `tailcat` and DERP relay metadata transparency

- Host-to-phone connections run over `tailcat` (WireGuard/Noise) with end-to-end encryption and mutual authentication pinned to paired node public keys — no Tailscale account is needed.
- `tailcat` uses a Tailscale DERP (Designated Encrypted Relay for Packets) server to **start** each connection (rendezvous and NAT hole-punching), then upgrades to a direct peer-to-peer WireGuard tunnel whenever NAT allows (relaying encrypted packets only if direct UDP is blocked). DERP relays **cannot** read challenges, payloads, or signatures, **but they can observe connection-start timing and endpoint IP addresses**.
- To avoid public Tailscale DERP servers entirely, pass `--derp-map-url` to `pocket-signer agent` (which persists `derp_map_url` in `~/.config/pocket-signer/config.json`) pointing at your own private DERP map.

## Push notification metadata trade-offs

iOS requires Apple Push Notification service (APNs) to wake a suspended app remotely. When wake-up push is enabled (`ntfy`, direct APNs `.p8`, or webhook), the notification provider observes **when** a wake-up was sent and an opaque `request_id` — never hostnames, keys, payloads, or signatures.

Using [short-lived daily certificates](../how-to/short-lived-certificates.md) with `--mode none` (the default) avoids push relays and third-party wake-up timing metadata altogether.

## Post-quantum implementation roadmap

- Native iOS 26+ `ssh-mldsa87-p384` signing uses Apple CryptoKit / Secure Enclave (including when falling back to CryptoKit software keys in device-only biometric Keychain on non-SE hardware).
- Adopting a formally verified constant-time ML-DSA implementation such as [`pq-code-package/mldsa-native`](https://github.com/pq-code-package/mldsa-native) for Go/C fallback paths (`ssh-mldsa44-ed25519`) is a tracked hardening milestone.

## Offline paper recovery (`PSREC1`)

Pocket Signer never exports Secure Enclave private keys and keeps software recovery key commands out of the host CLI so long-lived private keys never touch a development laptop, even during disaster recovery.

- **Separate passphrase-bound backup key:** creating a paper recovery sheet inside the iOS 26+ app generates an independent 32-byte `paper_seed` and derives a dedicated `ssh-mldsa87-p384` keypair from `(paper_seed, passphrase)` via Argon2id (`64 MiB`, `t=3`, `p=4`) and HKDF-SHA512. Printers, AirPrint spoolers, stray photos, and exported PDFs sit outside the iOS sandbox, so requiring a passphrase forces Argon2id plus ML-DSA-87/P-384 key derivation on every offline guess.
- **No private key at rest on the originating device:** after scan-back verification confirms the printed QR matches the expected 256-bit fingerprint, only the public-key reference stays on the phone (excluded from iCloud backups and `ssh-agent` sync).
- **Temporary recovery in `Keychain (Device-Only)`:** Apple's Secure Enclave cannot import external seeds or scalars, so scanning a paper sheet on a replacement device loads the key temporarily into device-only biometric Keychain (`Paper Recovery (Temp)` badge). Authoritative fail-closed provenance in `key-provenance.json` plus a per-sign check in `SwiftNativeSigner` ensure persistent red **"Here Be Dragons"** banners remain visible until the temporary key is wiped and removal syncs to paired Macs.

For creation and emergency recovery steps, see [How to back up and recover keys](../how-to/backup-and-recovery.md); for exact byte layouts and the golden vector, see [Paper recovery format (`PSREC1`)](../reference/paper-recovery-format.md).

## Backup and vulnerability reporting

- To prepare for a lost or broken phone, follow [How to back up and recover keys](../how-to/backup-and-recovery.md).
- To report a security vulnerability privately, use [GitHub private vulnerability reporting](https://github.com/transpire-dev/pocket-signer/security/advisories/new) and see [SECURITY.md](https://github.com/transpire-dev/pocket-signer/blob/main/SECURITY.md) for the full threat-model scope.
