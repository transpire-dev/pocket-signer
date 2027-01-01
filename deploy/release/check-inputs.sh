#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Check a release run's inputs before a job uses them. Inputs are passed
# through the environment, never interpolated into shell scripts:
#
#   VERSION=vX.Y.Z COMMIT=<40-hex-sha> GITHUB_SHA=<run-sha> GITHUB_REF=<ref> \
#     deploy/release/check-inputs.sh
#
# VERSION accepts vX.Y.Z or vX.Y.Z-beta.N (N >= 1, no leading zeros).
# COMMIT must be a full 40-char lowercase hex SHA matching GITHUB_SHA.
set -euo pipefail

fail() {
  echo "::error::$*"
  exit 1
}

# Never echo raw inputs: control characters (such as newlines) could inject
# workflow commands.
shown() {
  printf '%q' "$1"
}

version=${VERSION-}
commit=${COMMIT-}
sha=${GITHUB_SHA-}
ref=${GITHUB_REF-}

for name in version commit; do
  [[ ${!name} != *[[:cntrl:]]* ]] || fail "$name holds a control character, so it is not shown"
done

num='(0|[1-9][0-9]*)'
[[ $version =~ ^v$num\.$num\.$num(-beta\.[1-9][0-9]*)?$ ]] || \
  fail "version $(shown "$version") is not vX.Y.Z or vX.Y.Z-beta.N (N starts at 1, no leading zeros)"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || \
  fail "commit $(shown "$commit") is not a full 40-digit lowercase hex SHA"
[[ $sha =~ ^[0-9a-f]{40}$ ]] || \
  fail "GITHUB_SHA is unset or not a full SHA; this check runs inside a GitHub Actions job"
[[ $commit == "$sha" ]] || \
  fail "this run checked out $sha (tip of $(shown "${ref:-its ref}")), but commit input is $commit; dispatch again with main's current SHA"

echo "inputs: version $version, commit $commit"
if [[ -n ${GITHUB_OUTPUT:-} ]]; then
  if [[ $version == *-beta.* ]]; then
    printf 'prerelease=true\nlatest=false\n' >> "$GITHUB_OUTPUT"
  else
    printf 'prerelease=false\nlatest=true\n' >> "$GITHUB_OUTPUT"
  fi
fi
