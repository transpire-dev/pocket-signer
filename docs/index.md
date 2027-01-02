---
title: Pocket Signer
hide:
  - toc
---

<div class="ps-hero">
  <div class="ps-hero-icon">
    <img class="ps-icon-light" src="images/pocket-signer-logo-light.svg" alt="Pocket Signer modular-lattice key logo" width="96" height="100" />
    <img class="ps-icon-dark" src="images/pocket-signer-logo.svg" alt="Pocket Signer modular-lattice key logo" width="96" height="100" />
  </div>
  <div class="ps-hero-body">
    <h1>Pocket Signer</h1>
    <p>Keep long-lived SSH keys off your laptop and in your iPhone's Secure Enclave. Approve logins, Git commits, and daily certificates with Face ID — no Tailscale account or Bluetooth required.</p>
    <div class="ps-hero-actions">
      <a class="md-button md-button--primary" href="how-to/set-up-pocket-signer.html">Get started</a>
      <a class="md-button" href="https://testflight.apple.com/join/WbGUXdmr">Join TestFlight</a>
    </div>
  </div>
</div>

!!! note "New to SSH certificates or post-quantum keys?"
    You're in the right place — and it's totally fair if this feels like a lot right now. Pieces that barely moved for a decade (OpenSSH, Apple's Secure Enclave, post-quantum algorithms) are all shifting at once, and Pocket Signer is only a few days old. Good, secure access should be easy to understand and safe to use without wrestling with a long setup guide. Give us a week or two if you'd rather wait for smoother installers and defaults, or jump in with the [TestFlight](https://testflight.apple.com/join/WbGUXdmr) and [How to set up Pocket Signer](how-to/set-up-pocket-signer.md) if you don't mind early rough edges.

<div class="ps-cards">
  <div class="ps-card">
    <strong>Hardware Secure Enclave</strong>
    <span><code>ssh-mldsa87-p384</code> and NIST P-384 sign directly in Apple's Secure Enclave — keys never enter Mac or app RAM.</span>
  </div>
  <div class="ps-card">
    <strong>Phone-Verified Approvals</strong>
    <span>Your iPhone parses the raw signing bytes itself and raises a red banner on unknown or risky payloads.</span>
  </div>
  <div class="ps-card">
    <strong>Zero-Prompt Daily Badges</strong>
    <span>Mint a 12-hour SSH user certificate once each morning; SSH runs locally all day with no push relay required.</span>
  </div>
</div>

<figure class="ps-diagram">
  <img
    src="images/pocket-signer-architecture.svg"
    alt="Diagram of Pocket Signer showing a development Mac and an iPhone connected over tailcat (WireGuard with no Tailscale account required). On the host machine, SSH and git talk to pocket-signer agent over SSH_AUTH_SOCK; the agent caches public keys and serves a daily 12-hour certificate in RAM, forwarding signing challenges to the iPhone only when needed with optional payload-free wake-up push. On the iPhone, the Go core independently parses raw signing bytes before SwiftUI shows the Face ID approval screen and Apple Secure Enclave signs ssh-mldsa87-p384 or NIST P-384 directly in hardware."
    width="840"
    height="442"
  />
  <figcaption>Architecture and trust boundary between your development machine and iPhone.</figcaption>
</figure>

<div class="ps-screenshots">
  <figure>
    <button type="button" class="ps-zoom-trigger" commandfor="zoom-home-keys" command="show-modal" aria-label="Enlarge Keys tab screenshot">
      <img
        src="images/pocket-signer-keys.png"
        alt="Pocket Signer Keys tab on iPhone showing iPhone Primary (ssh-mldsa87-p384) and iPhone P-384 (ecdsa-sha2-nistp384) with green Secure Enclave badges, alongside iPhone Compat (ssh-mldsa44-ed25519) with an amber Keychain (Device-Only) badge."
        width="1260"
        height="2736"
        loading="lazy"
      />
    </button>
    <figcaption><strong>Secure Enclave</strong> vs. <strong>Keychain (Device-Only)</strong> badges (click to enlarge).</figcaption>
    <dialog id="zoom-home-keys" class="ps-lightbox" closedby="any" aria-label="Full-size screenshot: Keys tab">
      <div class="ps-lightbox-frame">
        <button type="button" class="ps-lightbox-close" commandfor="zoom-home-keys" command="close">Close</button>
        <img
          src="images/pocket-signer-keys.png"
          alt="Pocket Signer Keys tab on iPhone showing iPhone Primary (ssh-mldsa87-p384) and iPhone P-384 (ecdsa-sha2-nistp384) with green Secure Enclave badges, alongside iPhone Compat (ssh-mldsa44-ed25519) with an amber Keychain (Device-Only) badge."
          width="1260"
          height="2736"
          loading="lazy"
        />
      </div>
    </dialog>
  </figure>
  <figure>
    <button type="button" class="ps-zoom-trigger" commandfor="zoom-home-approve" command="show-modal" aria-label="Enlarge Approve screen screenshot">
      <img
        src="images/pocket-signer-approve-git.png"
        alt="Pocket Signer Approve screen on iPhone showing a green PHONE-VERIFIED PAYLOAD card for Sign git commit/tag (SSHSIG) with namespace git, sha512 digest, ssh-mldsa87-p384 key fingerprint for iPhone Primary in Secure Enclave, and Reject and Approve buttons."
        width="1260"
        height="2736"
        loading="lazy"
      />
    </button>
    <figcaption>Phone-verified signing prompt before Face ID (click to enlarge).</figcaption>
    <dialog id="zoom-home-approve" class="ps-lightbox" closedby="any" aria-label="Full-size screenshot: Approve screen for git commit">
      <div class="ps-lightbox-frame">
        <button type="button" class="ps-lightbox-close" commandfor="zoom-home-approve" command="close">Close</button>
        <img
          src="images/pocket-signer-approve-git.png"
          alt="Pocket Signer Approve screen on iPhone showing a green PHONE-VERIFIED PAYLOAD card for Sign git commit/tag (SSHSIG) with namespace git, sha512 digest, ssh-mldsa87-p384 key fingerprint for iPhone Primary in Secure Enclave, and Reject and Approve buttons."
          width="1260"
          height="2736"
          loading="lazy"
        />
      </div>
    </dialog>
  </figure>
</div>

## Supported algorithms

**`ssh-mldsa87-p384` (ML-DSA-87 + NIST P-384)** is the reason Pocket Signer exists: a **post-quantum hybrid** SSH key pairing classical elliptic-curve security (P-384) with quantum-resistant lattice cryptography (ML-DSA-87), signing directly inside Apple's Secure Enclave on iOS 26+. Use **NIST P-384** for GitHub and servers that do not yet run OpenSSH 10.7+ (see [Algorithms and compatibility](reference/algorithms.md)).

| Algorithm | Wire Name | Role | Key Storage | Signing Engine |
| :--- | :--- | :--- | :--- | :--- |
| **ML-DSA-87 + P-384** (OpenSSH 10.7) | `ssh-mldsa87-p384` | **★ Recommended (Post-Quantum Hybrid)** | Secure Enclave (iOS 26+) / Keychain fallback | Swift-native |
| **NIST P-384** | `ecdsa-sha2-nistp384` | Broad Compatibility (OpenSSH < 10.7 & GitHub) | Secure Enclave / Keychain fallback | Swift-native |
| **NIST P-521** | `ecdsa-sha2-nistp521` | Compatibility | Keychain (Device-Only, biometric) | Swift-native (`CryptoKit`) |
| **ML-DSA-44 + Ed25519** (OpenSSH 10.6) | `ssh-mldsa44-ed25519` | Compatibility (OpenSSH 10.6) | Keychain (Device-Only, biometric) | Go core (zeroed after call) |

## How-to guides

<div class="ps-cards">
  <a class="ps-card" href="how-to/set-up-pocket-signer.html">
    <strong>Set up Pocket Signer</strong>
    <span>Install the iOS app and CLI (macOS or Linux), pair, and test your first SSH or GitHub login.</span>
  </a>
  <a class="ps-card" href="how-to/configure-macos.html">
    <strong>Configure macOS</strong>
    <span>Notarized binary verification, <code>brew services</code> / <code>launchd</code>, <code>IdentityAgent</code>, and OpenSSH 10.7.</span>
  </a>
  <a class="ps-card" href="how-to/short-lived-certificates.html">
    <strong>Use short-lived certificates</strong>
    <span>Trust your phone once as an SSH CA and mint 12-hour in-RAM daily badges.</span>
  </a>
  <a class="ps-card" href="how-to/sign-git-commits.html">
    <strong>Sign Git commits</strong>
    <span>Sign commits and tags with Face ID, and verify them on GitHub and locally.</span>
  </a>
  <a class="ps-card" href="how-to/wake-up-notifications.html">
    <strong>Set up wake-up notifications</strong>
    <span>Optional payload-free wake-up pings via <code>ntfy</code>, webhooks, or direct APNs <code>.p8</code>.</span>
  </a>
  <a class="ps-card" href="how-to/backup-and-recovery.html">
    <strong>Back up and recover keys</strong>
    <span>Create an offline paper recovery sheet, enroll an independent backup key, and recover from a lost phone.</span>
  </a>
</div>

## Reference & explanation

- [Algorithms and compatibility](reference/algorithms.md), [CLI and configuration](reference/cli.md), & [Paper recovery format (`PSREC1`)](reference/paper-recovery-format.md) — exact flags, `config.json` defaults, webhook formats, and offline recovery specification.
- [How Pocket Signer works](explanation/how-pocket-signer-works.md) & [Security model](explanation/security-model.md) — `tailcat`, DERP relays, short-lived certificates, and iPhone vs. YubiKey trade-offs.

Building the iOS app from source, running the headless simulator, writing inspection extensions, and cutting releases live under the **Developing Pocket Signer** tab.
