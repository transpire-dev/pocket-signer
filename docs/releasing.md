# Cutting a Release

Host CLI releases are built, signed, notarized with Apple, attested with GitHub build provenance, and published entirely on Linux (`ubuntu-latest`) runners by [`.github/workflows/release.yml`](../.github/workflows/release.yml) using a SHA-256-pinned `rcodesign` (`apple-codesign` 0.29.0) binary.

## One-Time GitHub Environment Setup

Create two GitHub Environments under **Settings → Environments** in `transpire-dev/pocket-signer` (restrict both environments' **Deployment branches and tags** to `main`):

1. **`release`** (holds Apple signing/notarization credentials; add required reviewer approval):
   - Secrets:
     - `DEVELOPER_ID_P12` — base64-encoded `Developer ID Application: Transpire LLC (NKU75CHVY2)` `.p12`
     - `DEVELOPER_ID_P12_PASSWORD` — `.p12` import password
     - `NOTARY_KEY` — App Store Connect API `.p8` private key (PEM contents)
   - Variables:
     - `NOTARY_KEY_ID` — App Store Connect API Key ID
     - `NOTARY_ISSUER_ID` — App Store Connect Issuer UUID
2. **`publish`** (no secrets; add required reviewer approval):
   - Gates tagging and publishing the GitHub Release so you can inspect the `final` artifact first.
   - The `build` job fails closed if `publish` does not exist or has no `required_reviewers` rule.

## Dispatching a Release

Ensure `main` is green on CI, then dispatch `release.yml` with the exact unused version tag (`vX.Y.Z` or `vX.Y.Z-beta.N`) and `origin/main` SHA:

```bash
git fetch origin main
gh workflow run release.yml \
  --ref main \
  -f version=v0.1.2 \
  -f commit="$(git rev-parse origin/main)"
```

Approve the `release` environment (runs `sign` + `notarize`), optionally download and inspect the `final` artifact, and approve `publish` to push the tag and publish:

- `pocket-signer-vX.Y.Z-darwin-arm64.tar.gz` (Developer ID signed + Apple notarized)
- `pocket-signer-vX.Y.Z-darwin-amd64.tar.gz` (Developer ID signed + Apple notarized)
- `pocket-signer-vX.Y.Z-linux-amd64.tar.gz`
- `pocket-signer-vX.Y.Z-linux-arm64.tar.gz`
- `SHA256SUMS`

## Local Smoke Test

You can test signing a locally cross-compiled Go binary on Linux or macOS using the same pinned `rcodesign` release and Developer ID `.p12`:

```bash
./deploy/release/install-rcodesign.sh --dest /tmp/ps-bin
export PATH="/tmp/ps-bin:$PATH"
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=v0.0.0-local" -o dist/darwin-arm64/pocket-signer ./cmd/pocket-signer
DEVELOPER_ID_P12_PASSWORD='...' ./deploy/release/macsign.sh sign \
  --p12 /path/to/developer-id.p12 \
  --password-env DEVELOPER_ID_P12_PASSWORD \
  --bin dist/darwin-arm64/pocket-signer
```

On macOS, you can also double-check the signed binary with `codesign --verify --strict --verbose=2 dist/darwin-arm64/pocket-signer`.
