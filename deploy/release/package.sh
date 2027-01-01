#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Package pocket-signer release tarballs and SHA256SUMS for GitHub Releases:
#
#   deploy/release/package.sh vX.Y.Z OUTDIR
#
# Expects binaries in:
#   dist/darwin-arm64/pocket-signer
#   dist/darwin-amd64/pocket-signer
#   dist/linux-amd64/pocket-signer
#   dist/linux-arm64/pocket-signer
#
# Writes into OUTDIR:
#   pocket-signer-VERSION-darwin-arm64.tar.gz
#   pocket-signer-VERSION-darwin-amd64.tar.gz
#   pocket-signer-VERSION-linux-amd64.tar.gz
#   pocket-signer-VERSION-linux-arm64.tar.gz
#   SHA256SUMS
set -euo pipefail

usage() {
  echo "usage: deploy/release/package.sh VERSION OUTDIR" >&2
  echo "  packages dist/{darwin-arm64,darwin-amd64,linux-amd64,linux-arm64}/pocket-signer" >&2
}

if [[ $# -ne 2 ]]; then
  usage
  exit 2
fi

version=$1
outdir=$2

targets=(darwin-arm64 darwin-amd64 linux-amd64 linux-arm64)
for target in "${targets[@]}"; do
  [[ -f "dist/$target/pocket-signer" ]] || {
    echo "package.sh: missing dist/$target/pocket-signer" >&2
    exit 1
  }
done
[[ -f LICENSE ]] || {
  echo "package.sh: missing LICENSE in repository root" >&2
  exit 1
}

mkdir -p "$outdir"
stage=$(mktemp -d "${TMPDIR:-/tmp}/ps-package.XXXXXX")
trap 'rm -rf "$stage"' EXIT

pack() {
  local name=$1
  shift
  mkdir "$stage/$name"
  cp -p "$@" "$stage/$name/"
  # COPYFILE_DISABLE prevents macOS tar from adding ._ AppleDouble files.
  COPYFILE_DISABLE=1 tar -czf "$outdir/$name.tar.gz" -C "$stage" "$name"
}

files=()
for target in "${targets[@]}"; do
  name="pocket-signer-${version}-${target}"
  pack "$name" "dist/$target/pocket-signer" LICENSE
  files+=("$name.tar.gz")
done

if command -v shasum >/dev/null 2>&1; then
  (cd "$outdir" && shasum -a 256 "${files[@]}" > SHA256SUMS)
elif command -v sha256sum >/dev/null 2>&1; then
  (cd "$outdir" && sha256sum "${files[@]}" > SHA256SUMS)
else
  echo "package.sh: neither shasum nor sha256sum found" >&2
  exit 1
fi

for f in "${files[@]}" SHA256SUMS; do
  echo "$outdir/$f"
done
