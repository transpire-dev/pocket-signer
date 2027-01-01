#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Render Formula/pocket-signer.rb and push it to the Homebrew tap repository:
#
#   HOMEBREW_TAP_TOKEN=... deploy/release/update-homebrew-tap.sh \
#     --version vX.Y.Z \
#     --checksums dist/release/SHA256SUMS \
#     [--tap-repo transpire-dev/homebrew-tap | --tap-url URL] \
#     [--source-repo transpire-dev/pocket-signer] \
#     [--branch main]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RENDER="${SCRIPT_DIR}/render-homebrew-formula.sh"

usage() {
  cat <<'EOF'
usage: deploy/release/update-homebrew-tap.sh --version vX.Y.Z --checksums PATH [options]

Clone the Homebrew tap repository, update Formula/pocket-signer.rb for a stable
release, and push the commit if the formula changed.

Options:
  --version vX.Y.Z        Stable release tag (prereleases are rejected)
  --checksums PATH        Path to SHA256SUMS containing all 4 release tarballs
  --tap-repo OWNER/REPO   GitHub tap repository (default: transpire-dev/homebrew-tap)
  --tap-url URL           Explicit git URL for the tap (mutually exclusive with --tap-repo)
  --source-repo O/R       GitHub repository hosting the release (default: transpire-dev/pocket-signer)
  --branch NAME           Target branch in the tap repo (default: main)
  -h, --help              Show this help message

Environment:
  HOMEBREW_TAP_TOKEN      Required for https:// (and loopback http://) tap URLs.
                          Passed via git HTTP extraheader; never embedded in URLs.
EOF
}

fail() {
  echo "update-homebrew-tap.sh: $*" >&2
  exit 1
}

version=""
checksums=""
tap_repo="transpire-dev/homebrew-tap"
tap_repo_set=0
tap_url=""
source_repo="transpire-dev/pocket-signer"
branch="main"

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
    --tap-repo)
      [[ $# -ge 2 ]] || fail "--tap-repo requires a value"
      tap_repo="$2"
      tap_repo_set=1
      shift 2
      ;;
    --tap-url)
      [[ $# -ge 2 ]] || fail "--tap-url requires a value"
      [[ -n $2 ]] || fail "--tap-url must not be empty"
      tap_url="$2"
      shift 2
      ;;
    --source-repo)
      [[ $# -ge 2 ]] || fail "--source-repo requires a value"
      source_repo="$2"
      shift 2
      ;;
    --branch)
      [[ $# -ge 2 ]] || fail "--branch requires a value"
      branch="$2"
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
if [[ $tap_repo_set -eq 1 && -n $tap_url ]]; then
  fail "--tap-repo and --tap-url are mutually exclusive"
fi
if [[ -z $tap_url ]]; then
  if [[ ! $tap_repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    fail "--tap-repo '$tap_repo' must be OWNER/REPO"
  fi
  tap_url="https://github.com/${tap_repo}.git"
fi
[[ -n $branch ]] || fail "--branch must not be empty"

use_http_auth=0
auth_origin=""
auth_b64=""
tap_url_norm="$tap_url"
if [[ $tap_url == *://* ]]; then
  scheme_lower=$(printf '%s' "${tap_url%%://*}" | tr '[:upper:]' '[:lower:]')
  tap_url_norm="${scheme_lower}://${tap_url#*://}"
fi
case "$tap_url_norm" in
  https://*)
    use_http_auth=1
    ;;
  http://*)
    if [[ $tap_url_norm =~ ^http://(127\.0\.0\.1|\[::1\]):[0-9]+(/|$) ]]; then
      use_http_auth=1
    else
      fail "refusing insecure non-loopback http:// tap URL: ${tap_url}"
    fi
    ;;
esac

if [[ $use_http_auth -eq 1 ]]; then
  token="${HOMEBREW_TAP_TOKEN-}"
  if [[ -z ${token//[[:space:]]/} ]]; then
    fail "HOMEBREW_TAP_TOKEN environment variable is required for ${tap_url}"
  fi
  if [[ $token == *$'\n'* || $token == *$'\r'* ]]; then
    fail "HOMEBREW_TAP_TOKEN must not contain newline characters"
  fi
  auth_origin=$(printf '%s' "$tap_url_norm" | sed -E 's#^(https?://[^/]+).*#\1#')
  auth_b64=$(printf 'x-access-token:%s' "$token" | base64 | tr -d '\r\n')
fi

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ps-homebrew-tap.XXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT

RENDERED="${WORK_DIR}/pocket-signer.rb"
"$RENDER" \
  --version "$version" \
  --checksums "$checksums" \
  --repo "$source_repo" \
  --out "$RENDERED"

git_net() {
  if [[ $use_http_auth -eq 1 ]]; then
    GIT_TERMINAL_PROMPT=0 \
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="http.${auth_origin}/.extraheader" \
    GIT_CONFIG_VALUE_0="Authorization: Basic ${auth_b64}" \
      git "$@"
  else
    GIT_TERMINAL_PROMPT=0 git "$@"
  fi
}

TAP_DIR="${WORK_DIR}/tap"
git_net clone --quiet --depth 1 --branch "$branch" "$tap_url_norm" "$TAP_DIR"

mkdir -p "${TAP_DIR}/Formula"
cp "$RENDERED" "${TAP_DIR}/Formula/pocket-signer.rb"
chmod 0644 "${TAP_DIR}/Formula/pocket-signer.rb"

if [[ -z $(git -C "$TAP_DIR" status --porcelain -- Formula/pocket-signer.rb) ]]; then
  echo "Homebrew tap already up to date at ${version}"
  exit 0
fi

author_name="${GIT_AUTHOR_NAME:-github-actions[bot]}"
author_email="${GIT_AUTHOR_EMAIL:-41898282+github-actions[bot]@users.noreply.github.com}"

git -C "$TAP_DIR" add Formula/pocket-signer.rb
GIT_AUTHOR_NAME="$author_name" \
GIT_AUTHOR_EMAIL="$author_email" \
GIT_COMMITTER_NAME="${GIT_COMMITTER_NAME:-$author_name}" \
GIT_COMMITTER_EMAIL="${GIT_COMMITTER_EMAIL:-$author_email}" \
  git -C "$TAP_DIR" commit --quiet -m "pocket-signer: update formula to ${version}"

git_net -C "$TAP_DIR" push --quiet origin "$branch"
echo "Updated Homebrew tap Formula/pocket-signer.rb to ${version}"
