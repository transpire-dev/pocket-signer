#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Determine whether ios/ or watched user-facing docs/ (docs/explanation/,
# docs/how-to/, docs/reference/) changed for GitHub Actions CI gating.
# Writes `ios=true` or `ios=false` to $GITHUB_OUTPUT (or stdout if unset).
# Fails open to `ios=true` whenever git history cannot be diffed cleanly.
set -euo pipefail

out_file="${GITHUB_OUTPUT:-/dev/stdout}"
event_name="${EVENT_NAME:-}"
pr_base_sha="${PR_BASE_SHA:-}"
push_before="${PUSH_BEFORE:-}"
head_sha="${HEAD_SHA:-HEAD}"

if [[ "$event_name" == "workflow_dispatch" ]]; then
  echo "ios=true" >> "$out_file"
  exit 0
fi

if [[ "$event_name" == "pull_request" ]]; then
  if [[ -z "$pr_base_sha" ]] || ! git cat-file -e "${pr_base_sha}^{commit}" 2>/dev/null; then
    echo "ios=true" >> "$out_file"
    exit 0
  fi
  range="${pr_base_sha}...${head_sha}"
else
  if [[ -z "$push_before" || "$push_before" == "0000000000000000000000000000000000000000" ]] || ! git cat-file -e "${push_before}^{commit}" 2>/dev/null; then
    echo "ios=true" >> "$out_file"
    exit 0
  fi
  range="${push_before}..${head_sha}"
fi

if ! changed=$(git diff --name-only "$range" -- ios/ docs/explanation/ docs/how-to/ docs/reference/); then
  echo "ios=true" >> "$out_file"
elif [[ -n "$changed" ]]; then
  echo "ios=true" >> "$out_file"
else
  echo "ios=false" >> "$out_file"
fi
