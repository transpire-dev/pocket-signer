# How to sign Git commits

Sign Git commits and tags with a key stored on your iPhone, inspecting the `SSHSIG` payload on screen before Face ID approves.

## 1. Save your chosen public key

List your synced keys and pick the one you want to sign commits with:

```bash
pocket-signer keys
```

- Use **`ecdsa-sha2-nistp384`** if you want GitHub to display the **Verified** badge on signed commits.
- Use **`ssh-mldsa87-p384`** if you are signing for local or internal OpenSSH 10.7+ verification.

Paste that single public key line into `~/.ssh/pocket-signer.pub` (or copy it with **Copy authorized_keys Line** in the iOS app):

```bash
cat <<'EOF' > ~/.ssh/pocket-signer.pub
ecdsa-sha2-nistp384 AAAA... iPhone P-384
EOF
```

## 2. Configure Git

```bash
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/pocket-signer.pub
git config --global commit.gpgsign true
```

If you are signing with **`ssh-mldsa87-p384`**, point Git at OpenSSH 10.7+ `ssh-keygen` (replace with `/opt/homebrew/bin/ssh-keygen` on Apple Silicon or `/usr/local/bin/ssh-keygen` on Intel macOS if `ssh-keygen` in `PATH` is older):

```bash
git config --global gpg.ssh.program "$(command -v ssh-keygen)"
```

## 3. Point Git at Pocket Signer's agent socket

Git invokes `ssh-keygen -Y sign`, which reads `SSH_AUTH_SOCK` (not `~/.ssh/config` `IdentityAgent`).

- **If you set `SSH_AUTH_SOCK` globally in your shell**, `git commit` works directly.
- **If you use `IdentityAgent` only** (to coexist with Secretive or 1Password), pass `SSH_AUTH_SOCK` for commits or wrap it in a shell alias:

```bash
SSH_AUTH_SOCK=~/.config/pocket-signer/agent.sock git commit -m "docs: update guide"
```

When you run `git commit`, open Pocket Signer on your iPhone within the 90-second approval window and approve with Face ID. OpenSSH signs a SHA-512 digest of the commit object (`SSHSIG`), so the phone shows the `git` namespace, digest, and signing key fingerprint.

<figure class="ps-screenshot-single">
  <button type="button" class="ps-zoom-trigger" commandfor="zoom-git-approve" command="show-modal" aria-label="Enlarge Git commit signing approval screenshot">
    <img
      src="../images/pocket-signer-approve-git.png"
      alt="Pocket Signer Approve screen on iPhone showing a green PHONE-VERIFIED PAYLOAD card for Sign git commit/tag (SSHSIG) with namespace git, sha512 digest, ssh-mldsa87-p384 key fingerprint for iPhone Primary in Secure Enclave, and Reject and Approve buttons."
      width="1260"
      height="2736"
      loading="lazy"
    />
  </button>
  <figcaption>Phone-verified Git commit signing approval screen on iPhone (click to enlarge).</figcaption>
  <dialog id="zoom-git-approve" class="ps-lightbox" closedby="any" aria-label="Full-size screenshot: Git commit signing approval">
    <div class="ps-lightbox-frame">
      <button type="button" class="ps-lightbox-close" commandfor="zoom-git-approve" command="close">Close</button>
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

## 4. Verify commits on GitHub and locally

### GitHub

In GitHub, open **Settings → SSH and GPG keys → New SSH key**, switch **Key type** to **Signing Key** (GitHub tracks Signing Keys separately from Authentication Keys), and paste the contents of `~/.ssh/pocket-signer.pub`.

### Local `git log --show-signature`

Create an allowed signers file mapping your Git email to your public key:

```bash
echo "you@example.com $(cat ~/.ssh/pocket-signer.pub)" >> ~/.ssh/allowed_signers
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
git log --show-signature -n 1
```
