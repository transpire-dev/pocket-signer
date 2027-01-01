#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Render the Homebrew Formula/pocket-signer.rb from a stable release version
# and its SHA256SUMS file:
#
#   deploy/release/render-homebrew-formula.sh \
#     --version vX.Y.Z \
#     --checksums dist/release/SHA256SUMS \
#     [--repo transpire-dev/pocket-signer] \
#     [--out Formula/pocket-signer.rb]
set -euo pipefail

usage() {
  cat <<'EOF'
usage: deploy/release/render-homebrew-formula.sh --version vX.Y.Z --checksums PATH [--repo OWNER/REPO] [--out PATH]

Render Homebrew Formula/pocket-signer.rb for a stable release.

Options:
  --version vX.Y.Z    Stable release tag (prereleases are rejected)
  --checksums PATH    Path to SHA256SUMS containing all 4 release tarballs
  --repo OWNER/REPO   GitHub repository hosting the release (default: transpire-dev/pocket-signer)
  --out PATH          Write formula to PATH atomically (default: stdout)
  -h, --help          Show this help message
EOF
}

fail() {
  echo "render-homebrew-formula.sh: $*" >&2
  exit 1
}

version=""
checksums=""
repo="transpire-dev/pocket-signer"
out=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || fail "--version requires a value"
      version="$2"
      shift 2
      ;;
    --checksums)
      [[ $# -ge 2 ]] || fail "--checksums requires a value"
      checksums="$2"
      shift 2
      ;;
    --repo)
      [[ $# -ge 2 ]] || fail "--repo requires a value"
      repo="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 ]] || fail "--out requires a value"
      out="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown option: $1"
      ;;
  esac
done

[[ -n $version ]] || fail "--version is required"
[[ -n $checksums ]] || fail "--checksums is required"
[[ -f $checksums ]] || fail "checksums file not found: $checksums"

if [[ $version == *[[:cntrl:]]* ]]; then
  fail "version contains control characters"
fi
num='(0|[1-9][0-9]*)'
if [[ ! $version =~ ^v${num}\.${num}\.${num}$ ]]; then
  fail "version '$version' is not a stable vX.Y.Z release tag"
fi
if [[ ! $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  fail "repo '$repo' must be OWNER/REPO"
fi

extract_sha() {
  local target="$1"
  local filename="pocket-signer-${version}-${target}.tar.gz"
  local matches count sha

  # Strip CR so CRLF SHA256SUMS files work cleanly on macOS and Linux.
  matches=$(tr -d '\r' < "$checksums" | awk -v fname="$filename" '
    NF == 2 && $2 == fname { print $1 }
  ')
  if [[ -z $matches ]]; then
    fail "missing checksum entry for ${filename} in ${checksums}"
  fi
  count=$(printf '%s\n' "$matches" | wc -l | tr -d '[:space:]')
  if [[ $count -ne 1 ]]; then
    fail "expected 1 checksum entry for ${filename}, found ${count}"
  fi
  sha="$matches"
  if [[ ! $sha =~ ^[0-9a-f]{64}$ ]]; then
    fail "invalid SHA-256 digest for ${filename}: '${sha}'"
  fi
  printf '%s' "$sha"
}

sha_darwin_arm64=$(extract_sha "darwin-arm64")
sha_darwin_amd64=$(extract_sha "darwin-amd64")
sha_linux_arm64=$(extract_sha "linux-arm64")
sha_linux_amd64=$(extract_sha "linux-amd64")

render() {
  cat <<EOF
class PocketSigner < Formula
  desc "SSH and short-lived certificate signer backed by iPhone"
  homepage "https://github.com/${repo}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/${repo}/releases/download/${version}/pocket-signer-${version}-darwin-arm64.tar.gz"
      sha256 "${sha_darwin_arm64}"
    end

    on_intel do
      url "https://github.com/${repo}/releases/download/${version}/pocket-signer-${version}-darwin-amd64.tar.gz"
      sha256 "${sha_darwin_amd64}"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/${repo}/releases/download/${version}/pocket-signer-${version}-linux-arm64.tar.gz"
      sha256 "${sha_linux_arm64}"
    end

    on_intel do
      url "https://github.com/${repo}/releases/download/${version}/pocket-signer-${version}-linux-amd64.tar.gz"
      sha256 "${sha_linux_amd64}"
    end
  end

  def install
    bin.install "pocket-signer"
  end

  service do
    run [opt_bin/"pocket-signer", "agent"]
    keep_alive true
    log_path var/"log/pocket-signer.log"
    error_log_path var/"log/pocket-signer.log"
  end

  def caveats
    <<~EOS
      To start the Pocket Signer SSH agent in the background:
        brew services start pocket-signer

      Point SSH at the agent socket (~/.config/pocket-signer/agent.sock):
        IdentityAgent ~/.config/pocket-signer/agent.sock
      or in your shell:
        export SSH_AUTH_SOCK="\$HOME/.config/pocket-signer/agent.sock"

      Then pair your iPhone or iPad:
        pocket-signer pair
    EOS
  end

  test do
    assert_match "pocket-signer v#{version}", shell_output("#{bin}/pocket-signer version")
  end
end
EOF
}

if [[ -n $out ]]; then
  out_dir=$(dirname "$out")
  mkdir -p "$out_dir"
  tmp=$(mktemp "${out_dir}/.pocket-signer.rb.XXXXXX")
  trap 'rm -f "${tmp:-}"' EXIT
  render > "$tmp"
  chmod 0644 "$tmp"
  mv "$tmp" "$out"
  tmp=""
else
  render
fi
