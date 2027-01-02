# How to cut a release

Host CLI releases are built, signed, notarized with Apple, attested with GitHub build provenance, and published entirely on Linux (`ubuntu-latest`) runners by [`.github/workflows/release.yml`](https://github.com/transpire-dev/pocket-signer/blob/main/.github/workflows/release.yml) using a SHA-256-pinned `rcodesign` (`apple-codesign` 0.29.0) binary.

## One-time GitHub Environment setup

Create two GitHub Environments under **Settings → Environments** in `transpire-dev/pocket-signer` (restrict both environments' **Deployment branches and tags** to `main`):

1. **`release`** (holds Apple signing/notarization credentials; add required reviewer approval):
   - Secrets:
     - `DEVELOPER_ID_P12` — base64-encoded `Developer ID Application: Transpire LLC (NKU75CHVY2)` `.p12`
     - `DEVELOPER_ID_P12_PASSWORD` — `.p12` import password
     - `NOTARY_KEY` — App Store Connect API `.p8` private key (PEM contents)
   - Variables:
     - `NOTARY_KEY_ID` — App Store Connect API Key ID
     - `NOTARY_ISSUER_ID` — App Store Connect Issuer UUID
2. **`publish`** (holds the Homebrew tap push token; add required reviewer approval):
   - Gates tagging, publishing the GitHub Release, and updating [`transpire-dev/homebrew-tap`](https://github.com/transpire-dev/homebrew-tap) so you can inspect the `final` artifact first.
   - The `build` job fails closed if `publish` does not exist or has no `required_reviewers` rule.
   - Secrets:
     - `HOMEBREW_TAP_TOKEN` — GitHub fine-grained Personal Access Token scoped **only** to `transpire-dev/homebrew-tap` with `Contents: Read and write` permission.
   - On stable releases (`vX.Y.Z`), `publish` verifies `HOMEBREW_TAP_TOKEN` is non-empty **before** pushing the git tag or creating the GitHub Release, then runs `deploy/release/update-homebrew-tap.sh` after the release is published. Prereleases (`vX.Y.Z-beta.N`) leave the Homebrew tap untouched.

## Dispatch a release

Ensure `main` is green on CI, then dispatch `release.yml` with the exact unused version tag (`vX.Y.Z` or `vX.Y.Z-beta.N`) and `origin/main` SHA:

```bash
git fetch origin main
gh workflow run release.yml \
  --ref main \
  -f version=vX.Y.Z \
  -f commit="$(git rev-parse origin/main)"
```

Approve the `release` environment (runs `sign` + `notarize`), optionally download and inspect the `final` artifact, and approve `publish` to push the tag and publish:

- `pocket-signer-vX.Y.Z-darwin-arm64.tar.gz` (Developer ID signed + Apple notarized)
- `pocket-signer-vX.Y.Z-darwin-amd64.tar.gz` (Developer ID signed + Apple notarized)
- `pocket-signer-vX.Y.Z-linux-amd64.tar.gz`
- `pocket-signer-vX.Y.Z-linux-arm64.tar.gz`
- `SHA256SUMS`

For stable releases (`vX.Y.Z`), `publish` also updates `Formula/pocket-signer.rb` in `transpire-dev/homebrew-tap`.

## Manually sync the Homebrew tap

If you ever need to seed or re-sync `transpire-dev/homebrew-tap` locally for an already-published stable release:

```bash
(
  set -euo pipefail
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  gh release download vX.Y.Z -R transpire-dev/pocket-signer -p SHA256SUMS -O "$TMP/SHA256SUMS"
  ./deploy/release/update-homebrew-tap.sh \
    --version vX.Y.Z \
    --checksums "$TMP/SHA256SUMS" \
    --tap-url git@github.com:transpire-dev/homebrew-tap.git
)
```

## Local smoke test

Test signing a locally cross-compiled Go binary on Linux or macOS using the same pinned `rcodesign` release and Developer ID `.p12`:

```bash
./deploy/release/install-rcodesign.sh --dest /tmp/ps-bin
export PATH="/tmp/ps-bin:$PATH"
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=v0.0.0-local" -o dist/darwin-arm64/pocket-signer ./cmd/pocket-signer
DEVELOPER_ID_P12_PASSWORD='...' ./deploy/release/macsign.sh sign \
  --p12 /path/to/developer-id.p12 \
  --password-env DEVELOPER_ID_P12_PASSWORD \
  --bin dist/darwin-arm64/pocket-signer
```

On macOS, double-check the signed binary with `codesign --verify --strict --verbose=2 dist/darwin-arm64/pocket-signer`.
