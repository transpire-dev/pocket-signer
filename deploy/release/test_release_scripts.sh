#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Automated tests for deploy/release/check-inputs.sh and deploy/release/package.sh.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CHECK="${REPO_ROOT}/deploy/release/check-inputs.sh"
PACKAGE="${REPO_ROOT}/deploy/release/package.sh"
MACSIGN="${REPO_ROOT}/deploy/release/macsign.sh"

TMPDIR_TEST="$(mktemp -d "${TMPDIR:-/tmp}/ps-release-test.XXXXXX")"
trap 'rm -rf "${TMPDIR_TEST}"' EXIT

SHA_OK="0123456789abcdef0123456789abcdef01234567"
SHA_OTHER="fedcba9876543210fedcba9876543210fedcba98"

assert_check_ok() {
  local version="$1" want_pre="$2" want_latest="$3"
  local out_file="${TMPDIR_TEST}/gh_out"
  : > "$out_file"
  VERSION="$version" COMMIT="$SHA_OK" GITHUB_SHA="$SHA_OK" GITHUB_REF="refs/heads/main" GITHUB_OUTPUT="$out_file" \
    "$CHECK" >/dev/null
  grep -qx "prerelease=${want_pre}" "$out_file" || {
    echo "FAIL: $version expected prerelease=${want_pre}, got $(cat "$out_file")" >&2
    exit 1
  }
  grep -qx "latest=${want_latest}" "$out_file" || {
    echo "FAIL: $version expected latest=${want_latest}, got $(cat "$out_file")" >&2
    exit 1
  }
}

assert_check_fail() {
  local label="$1" version="$2" commit="$3" gsha="$4"
  local out
  if out=$(VERSION="$version" COMMIT="$commit" GITHUB_SHA="$gsha" GITHUB_REF="refs/heads/main" "$CHECK" 2>&1); then
    echo "FAIL: expected failure for ${label}, succeeded with: ${out}" >&2
    exit 1
  fi
  grep -q '^::error::' <<<"$out" || {
    echo "FAIL: ${label} did not emit ::error:: line: ${out}" >&2
    exit 1
  }
}

# check-inputs.sh acceptance cases
assert_check_ok "v0.1.2" "false" "true"
assert_check_ok "v1.0.0" "false" "true"
assert_check_ok "v0.2.0-beta.1" "true" "false"
assert_check_ok "v0.2.0-beta.12" "true" "false"

# check-inputs.sh rejection cases
assert_check_fail "missing v prefix" "0.1.2" "$SHA_OK" "$SHA_OK"
assert_check_fail "leading zero minor" "v0.01.2" "$SHA_OK" "$SHA_OK"
assert_check_fail "beta.0" "v0.1.2-beta.0" "$SHA_OK" "$SHA_OK"
assert_check_fail "newline injection" $'v0.1.2\n::set-env::x' "$SHA_OK" "$SHA_OK"
assert_check_fail "short sha" "v0.1.2" "0123456" "$SHA_OK"
assert_check_fail "uppercase sha" "v0.1.2" "0123456789ABCDEF0123456789ABCDEF01234567" "$SHA_OK"
assert_check_fail "sha mismatch" "v0.1.2" "$SHA_OTHER" "$SHA_OK"
assert_check_fail "missing GITHUB_SHA" "v0.1.2" "$SHA_OK" ""

# macsign.sh --help & syntax
bash -n "$MACSIGN"
"$MACSIGN" --help >/dev/null

# package.sh end-to-end test in isolated workspace
WORK="${TMPDIR_TEST}/pkgwork"
mkdir -p "$WORK"
cp "${REPO_ROOT}/LICENSE" "$WORK/LICENSE"
for target in darwin-arm64 darwin-amd64 linux-amd64 linux-arm64; do
  mkdir -p "$WORK/dist/$target"
  printf '#!/bin/sh\necho pocket-signer %s\n' "$target" > "$WORK/dist/$target/pocket-signer"
  chmod 0755 "$WORK/dist/$target/pocket-signer"
done

(cd "$WORK" && "$PACKAGE" "v0.1.2" "dist/release" >/dev/null)

for target in darwin-arm64 darwin-amd64 linux-amd64 linux-arm64; do
  archive="$WORK/dist/release/pocket-signer-v0.1.2-${target}.tar.gz"
  [[ -f "$archive" ]] || { echo "FAIL: missing $archive" >&2; exit 1; }
  listing=$(tar -tzf "$archive")
  grep -qx "pocket-signer-v0.1.2-${target}/pocket-signer" <<<"$listing" || {
    echo "FAIL: archive $archive missing pocket-signer binary: $listing" >&2
    exit 1
  }
  grep -qx "pocket-signer-v0.1.2-${target}/LICENSE" <<<"$listing" || {
    echo "FAIL: archive $archive missing LICENSE: $listing" >&2
    exit 1
  }
done

if command -v shasum >/dev/null 2>&1; then
  (cd "$WORK/dist/release" && shasum -a 256 -c SHA256SUMS >/dev/null)
else
  (cd "$WORK/dist/release" && sha256sum -c SHA256SUMS >/dev/null)
fi

echo "OK: deploy/release script tests passed."
