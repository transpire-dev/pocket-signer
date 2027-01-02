#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Automated tests for scripts/detect-ios-changes.sh.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DETECT="${SCRIPT_DIR}/detect-ios-changes.sh"

TMPDIR_TEST="$(mktemp -d "${TMPDIR:-/tmp}/ps-detect-ios.XXXXXX")"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

REPO="${TMPDIR_TEST}/repo"
mkdir -p "$REPO"
git -C "$REPO" init -q
git -C "$REPO" config user.name "Test"
git -C "$REPO" config user.email "test@example.invalid"

echo "readme" > "$REPO/README.md"
git -C "$REPO" add README.md
git -C "$REPO" commit -q -m "initial"
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)

echo "docs" >> "$REPO/README.md"
git -C "$REPO" add README.md
git -C "$REPO" commit -q -m "docs only"
DOCS_SHA=$(git -C "$REPO" rev-parse HEAD)

mkdir -p "$REPO/ios"
echo "// swift" > "$REPO/ios/File.swift"
git -C "$REPO" add ios/File.swift
git -C "$REPO" commit -q -m "ios change"
IOS_SHA=$(git -C "$REPO" rev-parse HEAD)

mkdir -p "$REPO/docs/explanation"
echo "# Security" > "$REPO/docs/explanation/security-model.md"
git -C "$REPO" add docs/explanation/security-model.md
git -C "$REPO" commit -q -m "bundled docs change"
BUNDLED_DOCS_SHA=$(git -C "$REPO" rev-parse HEAD)

mkdir -p "$REPO/docs/how-to"
echo "# Configure macOS" > "$REPO/docs/how-to/configure-macos.md"
git -C "$REPO" add docs/how-to/configure-macos.md
git -C "$REPO" commit -q -m "how-to docs change"
HOW_TO_DOCS_SHA=$(git -C "$REPO" rev-parse HEAD)

mkdir -p "$REPO/docs/reference"
echo "# Algorithms" > "$REPO/docs/reference/algorithms.md"
git -C "$REPO" add docs/reference/algorithms.md
git -C "$REPO" commit -q -m "reference docs change"
REFERENCE_DOCS_SHA=$(git -C "$REPO" rev-parse HEAD)

mkdir -p "$REPO/docs/development"
echo "# Dev" > "$REPO/docs/development/index.md"
git -C "$REPO" add docs/development/index.md
git -C "$REPO" commit -q -m "development docs change"
DEV_DOCS_SHA=$(git -C "$REPO" rev-parse HEAD)

# Create an unrelated orphan commit so git diff base...orphan exits 128 (no merge base)
git -C "$REPO" checkout -q --orphan unrelated
git -C "$REPO" rm -rfq .
echo "orphan" > "$REPO/README.md"
git -C "$REPO" add README.md
git -C "$REPO" commit -q -m "orphan"
ORPHAN_SHA=$(git -C "$REPO" rev-parse HEAD)

assert_detect() {
  local label=$1 want=$2 want_err=$3
  shift 3
  local out_file="${TMPDIR_TEST}/out"
  local err_file="${TMPDIR_TEST}/err"
  : > "$out_file"
  : > "$err_file"
  (cd "$REPO" && env GITHUB_OUTPUT="$out_file" "$@" "$DETECT" 2>"$err_file")
  local got err
  got=$(cat "$out_file")
  err=$(cat "$err_file")
  if [[ "$got" != "ios=${want}" ]]; then
    echo "FAIL: ${label}: got '${got}', want 'ios=${want}' (stderr: ${err})" >&2
    exit 1
  fi
  if [[ -z "$want_err" && -n "$err" ]]; then
    echo "FAIL: ${label}: unexpected stderr: ${err}" >&2
    exit 1
  fi
  if [[ -n "$want_err" ]] && ! grep -q "$want_err" <<<"$err"; then
    echo "FAIL: ${label}: stderr '${err}' missing expected '${want_err}'" >&2
    exit 1
  fi
}

assert_detect "workflow_dispatch" "true" "" EVENT_NAME=workflow_dispatch
assert_detect "push docs only" "false" "" EVENT_NAME=push PUSH_BEFORE="$BASE_SHA" HEAD_SHA="$DOCS_SHA"
assert_detect "push ios changed" "true" "" EVENT_NAME=push PUSH_BEFORE="$DOCS_SHA" HEAD_SHA="$IOS_SHA"
assert_detect "push initial all-zeros before" "true" "" EVENT_NAME=push PUSH_BEFORE="0000000000000000000000000000000000000000" HEAD_SHA="$DOCS_SHA"
assert_detect "pull_request docs only" "false" "" EVENT_NAME=pull_request PR_BASE_SHA="$BASE_SHA" HEAD_SHA="$DOCS_SHA"
assert_detect "pull_request ios changed" "true" "" EVENT_NAME=pull_request PR_BASE_SHA="$BASE_SHA" HEAD_SHA="$IOS_SHA"
assert_detect "push bundled docs changed" "true" "" EVENT_NAME=push PUSH_BEFORE="$IOS_SHA" HEAD_SHA="$BUNDLED_DOCS_SHA"
assert_detect "pull_request bundled docs changed" "true" "" EVENT_NAME=pull_request PR_BASE_SHA="$IOS_SHA" HEAD_SHA="$BUNDLED_DOCS_SHA"
assert_detect "push how-to docs changed" "true" "" EVENT_NAME=push PUSH_BEFORE="$BUNDLED_DOCS_SHA" HEAD_SHA="$HOW_TO_DOCS_SHA"
assert_detect "pull_request how-to docs changed" "true" "" EVENT_NAME=pull_request PR_BASE_SHA="$BUNDLED_DOCS_SHA" HEAD_SHA="$HOW_TO_DOCS_SHA"
assert_detect "push reference docs changed" "true" "" EVENT_NAME=push PUSH_BEFORE="$HOW_TO_DOCS_SHA" HEAD_SHA="$REFERENCE_DOCS_SHA"
assert_detect "pull_request reference docs changed" "true" "" EVENT_NAME=pull_request PR_BASE_SHA="$HOW_TO_DOCS_SHA" HEAD_SHA="$REFERENCE_DOCS_SHA"
assert_detect "push unwatched development docs only" "false" "" EVENT_NAME=push PUSH_BEFORE="$REFERENCE_DOCS_SHA" HEAD_SHA="$DEV_DOCS_SHA"
assert_detect "pull_request unwatched development docs only" "false" "" EVENT_NAME=pull_request PR_BASE_SHA="$REFERENCE_DOCS_SHA" HEAD_SHA="$DEV_DOCS_SHA"
assert_detect "pull_request unrelated histories fails open" "true" "no merge base" EVENT_NAME=pull_request PR_BASE_SHA="$BASE_SHA" HEAD_SHA="$ORPHAN_SHA"

echo "OK: detect-ios-changes.sh tests passed."
