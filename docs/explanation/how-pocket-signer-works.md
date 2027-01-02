# How Pocket Signer works

Pocket Signer splits your SSH workflow across two physically separated devices: your development machine runs a standard local SSH agent (`pocket-signer agent`) with zero long-lived private keys, while your iPhone holds the private keys behind Face ID and verifies every raw signing payload before unlocking them.

<figure class="ps-diagram">
  <img
    src="../images/pocket-signer-architecture.svg"
    alt="Diagram of Pocket Signer showing a development Mac and an iPhone connected over tailcat (WireGuard with no Tailscale account required). On the host machine, SSH and git talk to pocket-signer agent over SSH_AUTH_SOCK; the agent caches public keys and serves a daily 12-hour certificate in RAM, forwarding signing challenges to the iPhone only when needed with optional payload-free wake-up push. On the iPhone, the Go core independently parses raw signing bytes before SwiftUI shows the Face ID approval screen and Apple Secure Enclave signs ssh-mldsa87-p384 or NIST P-384 directly in hardware."
    width="840"
    height="442"
  />
  <figcaption>Architecture and trust boundary between your development machine and iPhone.</figcaption>
</figure>

## What `tailcat` is (no Tailscale account required)

Your host and iPhone talk over [`tailcat`](https://github.com/tailscale/tailcat), Tailscale's open-source, control-plane-free userspace WireGuard library.

- **No Tailscale account, no Tailscale app, and no Bluetooth:** pairing exchanges node public keys via a single-use QR code printed in your terminal.
- **Works across Wi-Fi and cellular:** `tailcat` establishes an end-to-end encrypted, mutually authenticated WireGuard tunnel pinned to paired node keys. Because there is no central control plane, both sides use a Tailscale DERP (Designated Encrypted Relay for Packets) server to **start** the connection and negotiate endpoints, then upgrade to a direct peer-to-peer WireGuard path whenever NAT allows (falling back to encrypted DERP packets only behind strict firewalls). You can point `--derp-map-url` at your own private DERP map if you prefer not to use public Tailscale DERP servers (see [Security model](security-model.md#tailcat-and-derp-relay-metadata-transparency)).
- **Public keys stay cached locally:** `pocket-signer agent` caches your phone's public keys on your host so `ssh-add -l` and SSH key negotiation never wake the phone.

## Why short-lived certificates

If you are used to copying `~/.ssh/id_*.pub` into `~/.ssh/authorized_keys` on every server:

- **Plain SSH keys** are a guest list taped to every door. Every server has to know every laptop you own, and if a laptop is compromised you have to scrub that key off every machine.
- **Short-lived SSH certificates** are a **12-hour visitor badge**. Every server trusts **one stamp** — your iPhone's public CA key — and checks that the badge's expiration timestamp has not passed.

Once each morning, your host generates a throwaway keypair in RAM, your iPhone stamps it for 12 hours behind Face ID, and all day `ssh` runs locally with zero phone prompts, zero push servers, and zero third-party wake-up metadata. When the 12-hour window ends, the badge expires automatically.

When you rotate laptops or spin up a fresh container, you do not touch `authorized_keys` on existing servers. *(Personal GitHub and GitLab accounts still require plain SSH keys; Pocket Signer signs those challenges directly over the same `SSH_AUTH_SOCK` socket.)*

To set this up, see [How to use short-lived certificates](../how-to/short-lived-certificates.md).

## Pocket Signer vs. a hardware security key (YubiKey)

Pocket Signer was built for developers who want hardware-backed post-quantum (`ssh-mldsa87-p384`) and NIST P-384 keys without fighting dongle ergonomics or blind button presses. Both approaches have clear trade-offs:

| Aspect | Pocket Signer (iPhone) | Hardware security key (e.g. YubiKey) |
| :--- | :--- | :--- |
| **Post-quantum `ssh-mldsa87-p384`** | Supported in Apple Secure Enclave (iOS 26+) | Not currently supported on mainstream USB tokens |
| **What you see before signing** | Phone-verified breakdown of username, algorithm, Git digest, cert principals, and expiry — with red high-risk warnings | Blind capacitive touch (host could substitute a different payload) |
| **Daily ergonomics** | Face ID + optional 12-hour daily certificates; works with laptop lid closed | Physical USB/NFC touch + repeated PIV PIN prompts |
| **Network & battery** | Requires phone power and network reachability (`tailcat`) when approving | Works completely offline with zero battery |
| **Approval window** | 90-second default timeout per request (`sign_timeout_seconds`) | Immediate local touch |

They pair well together: use Pocket Signer for daily ergonomics and post-quantum keys, and keep an independent backup key (a second iOS device, hardware token, or offline recovery key) for break-glass access; see [How to back up and recover keys](../how-to/backup-and-recovery.md).
