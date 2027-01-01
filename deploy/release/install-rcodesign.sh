#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Download (or read from --source-dir) and SHA-256 verify a pinned release of
# rcodesign (indygreg/apple-platform-rs apple-codesign) and install the
# rcodesign binary into --dest.
set -euo pipefail

PINNED_VERSION="0.29.0"

usage() {
  cat <<'EOF'
usage: deploy/release/install-rcodesign.sh --dest DIR [--version 0.29.0] [--source-dir DIR]

Download and verify the pinned apple-codesign (rcodesign) release tarball for
the current host OS/arch, then extract the rcodesign binary into DIR/rcodesign.

Options:
  --dest DIR        Directory where the rcodesign binary will be installed (required)
  --version VER     apple-codesign version (only pinned 0.29.0 is supported)
  --source-dir DIR  Read the release tarball from DIR instead of downloading
  -h, --help        Show this help message
EOF
}

die() {
  echo "install-rcodesign.sh: $*" >&2
  exit 1
}

dest=""
version="$PINNED_VERSION"
source_dir=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --dest)
      dest=${2:?"--dest needs a value"}
      shift 2
      ;;
    --version)
      version=${2:?"--version needs a value"}
      shift 2
      ;;
    --source-dir)
      source_dir=${2:?"--source-dir needs a value"}
      shift 2
      ;;
    *)
      die "unknown option: $1 (see --help)"
      ;;
  esac
done

[[ -n "$dest" ]] || die "missing --dest DIR (see --help)"
[[ "$version" == "$PINNED_VERSION" ]] || die "unsupported version '$version'; only pinned version $PINNED_VERSION has verified SHA-256 digests"

os=$(uname -s)
arch=$(uname -m)
case "${os}:${arch}" in
  Linux:x86_64)
    target="x86_64-unknown-linux-musl"
    want_sha="dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002"
    ;;
  Linux:aarch64|Linux:arm64)
    target="aarch64-unknown-linux-musl"
    want_sha="4af92c87ddf52f5f2d1258a3b4e56c7dcb8f1b2468df744976c5f139e031961f"
    ;;
  Darwin:arm64)
    target="aarch64-apple-darwin"
    want_sha="d1a532150adaf90048260d76359261aa716abafc45c53c5dc18845029184334a"
    ;;
  Darwin:x86_64)
    target="x86_64-apple-darwin"
    want_sha="14ef11bedd51a8d95eafd767939ae96d5900e5a61511bef75bb21db6e7c74140"
    ;;
  *)
    die "unsupported host platform ${os}/${arch}"
    ;;
esac

tarball="apple-codesign-${version}-${target}.tar.gz"
url="https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign%2F${version}/${tarball}"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ps-rcodesign.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

archive="${tmp}/${tarball}"
if [[ -n "$source_dir" ]]; then
  src="${source_dir}/${tarball}"
  [[ -f "$src" ]] || die "tarball not found in --source-dir: $src"
  cp "$src" "$archive"
else
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$archive" "$url" \
    || die "failed to download $url"
fi

if command -v sha256sum >/dev/null 2>&1; then
  got_sha=$(sha256sum "$archive" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  got_sha=$(shasum -a 256 "$archive" | awk '{print $1}')
else
  die "neither sha256sum nor shasum found to verify download"
fi

if [[ "$got_sha" != "$want_sha" ]]; then
  die "SHA-256 mismatch for ${tarball}: got ${got_sha}, want ${want_sha}"
fi

mkdir -p "$tmp/extract"
tar -xzf "$archive" -C "$tmp/extract"

bin_path=$(find "$tmp/extract" -type f -name rcodesign | head -n 1)
[[ -n "$bin_path" && -f "$bin_path" ]] || die "rcodesign binary not found inside ${tarball}"

mkdir -p "$dest"
install -m 0755 "$bin_path" "${dest}/rcodesign"
echo "installed rcodesign ${version} (${target}) to ${dest}/rcodesign"
