#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Cross-platform (Linux & macOS) Apple code signing and notarization helper for
# pocket-signer Mach-O CLI binaries (darwin/arm64 and darwin/amd64) backed by
# rcodesign (apple-codesign 0.29.0).
#
# Subcommands:
#   sign    sign one or more Mach-O CLI binaries with Developer ID .p12
#   submit  zip signed binaries and submit to Apple Notary API (no wait)
#   finish  wait for Apple notarization and verify status is Accepted
#
# Secrets are never echoed or passed on command lines. Passwords are read from
# named environment variables and written to 0600 temporary files deleted on exit.
set -euo pipefail

RCODESIGN="${RCODESIGN_BIN:-rcodesign}"
TMP_WORK=""

cleanup() {
  if [[ -n "${TMP_WORK:-}" && -d "$TMP_WORK" ]]; then
    rm -rf "$TMP_WORK"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
usage: deploy/release/macsign.sh SUBCOMMAND [OPTIONS]

  sign --p12 FILE --password-env VAR [--identifier BUNDLE_ID] --bin FILE [--bin FILE ...]
      Sign each Mach-O CLI binary with rcodesign (--for-notarization, which
      enforces Developer ID cert, Apple TSA timestamp, and Hardened Runtime),
      and confirm `go version -m` still reads Go build metadata.
      Default identifier: dev.transpire.pocketsigner.cli

  submit --bin FILE [--bin FILE ...] --key P8FILE --key-id ID --issuer ID
      Package all signed binaries into a single zip (preserving each binary's
      parent directory name so darwin-arm64/pocket-signer and
      darwin-amd64/pocket-signer coexist) and submit via `rcodesign notary-submit`
      without waiting. Prints only the submission UUID on stdout.

  finish --id SUBMISSION_ID --key P8FILE --key-id ID --issuer ID [--timeout DURATION]
      Wait for Apple notarization (default timeout 45m; supports Nh, Nm, Ns, or
      plain seconds), fetch the notary log, and fail closed unless status is
      exactly Accepted.
EOF
}

die() {
  echo "macsign.sh: $*" >&2
  exit 1
}

need_args() {
  local sub=$1 v
  shift
  for v in "$@"; do
    [[ -n ${!v:-} ]] || die "$sub: missing --${v//_/-}; see macsign.sh --help"
  done
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

parse_duration_seconds() {
  local raw=$1
  if [[ $raw =~ ^[0-9]+$ ]]; then
    echo "$raw"
  elif [[ $raw =~ ^([0-9]+)s$ ]]; then
    echo "${BASH_REMATCH[1]}"
  elif [[ $raw =~ ^([0-9]+)m$ ]]; then
    echo "$(( BASH_REMATCH[1] * 60 ))"
  elif [[ $raw =~ ^([0-9]+)h$ ]]; then
    echo "$(( BASH_REMATCH[1] * 3600 ))"
  else
    die "invalid duration '$raw' (use e.g. 3h, 45m, 600s, or integer seconds)"
  fi
}

json_status() {
  if command -v jq >/dev/null 2>&1; then
    jq -r '.status // empty'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json, sys; data = json.load(sys.stdin); print(data.get("status", "") if isinstance(data, dict) else "")'
  else
    die "neither jq nor python3 found to parse notary log JSON"
  fi
}

encode_api_key() {
  local out_path=$1 issuer=$2 key_id=$3 key_p8=$4
  (
    set +x
    "$RCODESIGN" encode-app-store-connect-api-key -o "$out_path" "$issuer" "$key_id" "$key_p8" >/dev/null 2>&1
  ) || die "failed to encode App Store Connect API key JSON"
  chmod 600 "$out_path"
}

cmd_sign() {
  local p12="" password_env="" identifier="dev.transpire.pocketsigner.cli"
  local bins=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --p12) p12=${2:?"--p12 needs a value"}; shift 2 ;;
      --password-env) password_env=${2:?"--password-env needs a value"}; shift 2 ;;
      --identifier) identifier=${2:?"--identifier needs a value"}; shift 2 ;;
      --bin) bins+=("${2:?"--bin needs a value"}"); shift 2 ;;
      *) die "sign: unknown option $1" ;;
    esac
  done
  need_args sign p12 password_env
  [[ ${#bins[@]} -gt 0 ]] || die "sign: at least one --bin FILE is required"
  [[ -f "$p12" ]] || die "sign: $p12 does not exist"
  [[ -n ${!password_env:-} ]] || die "sign: environment variable $password_env is empty or unset"
  need_cmd "$RCODESIGN"
  need_cmd go

  umask 077
  TMP_WORK=$(mktemp -d "${TMPDIR:-/tmp}/ps-sign.XXXXXX")

  local pw_file="$TMP_WORK/p12.pass"
  (
    set +x
    printf '%s' "${!password_env}" > "$pw_file"
  )
  chmod 600 "$pw_file"

  local bin
  for bin in "${bins[@]}"; do
    [[ -f "$bin" ]] || die "sign: binary $bin does not exist"
    "$RCODESIGN" sign \
      --p12-file "$p12" \
      --p12-password-file "$pw_file" \
      --for-notarization \
      --binary-identifier "$identifier" \
      "$bin"
    go version -m "$bin" >/dev/null || die "sign: go version -m cannot read $bin after signing"
    echo "signed $bin"
  done
}

cmd_submit() {
  local key="" key_id="" issuer=""
  local bins=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --bin) bins+=("${2:?"--bin needs a value"}"); shift 2 ;;
      --key) key=${2:?"--key needs a value"}; shift 2 ;;
      --key-id) key_id=${2:?"--key-id needs a value"}; shift 2 ;;
      --issuer) issuer=${2:?"--issuer needs a value"}; shift 2 ;;
      *) die "submit: unknown option $1" ;;
    esac
  done
  [[ ${#bins[@]} -gt 0 ]] || die "submit: at least one --bin FILE is required"
  need_args submit key key_id issuer
  [[ -f "$key" ]] || die "submit: $key does not exist"
  need_cmd "$RCODESIGN"
  need_cmd zip

  umask 077
  TMP_WORK=$(mktemp -d "${TMPDIR:-/tmp}/ps-submit.XXXXXX")

  mkdir -p "$TMP_WORK/payload"
  local i=0 bin parent base dest
  for bin in "${bins[@]}"; do
    [[ -f "$bin" ]] || die "submit: binary $bin does not exist"
    parent=$(basename "$(cd "$(dirname "$bin")" && pwd -P)")
    base=$(basename "$bin")
    dest="$TMP_WORK/payload/${i}-${parent}"
    mkdir -p "$dest"
    cp -p "$bin" "$dest/$base"
    i=$((i + 1))
  done

  (cd "$TMP_WORK" && zip -qr "$TMP_WORK/cli.zip" payload)

  local api_key_json="$TMP_WORK/api-key.json"
  encode_api_key "$api_key_json" "$issuer" "$key_id" "$key"

  local out=""
  if ! out=$("$RCODESIGN" notary-submit --api-key-file "$api_key_json" "$TMP_WORK/cli.zip" 2>&1); then
    [[ -z "$out" ]] || echo "$out" >&2
    die "submit: rcodesign notary-submit failed"
  fi

  local id=""
  id=$(sed -nE 's/.*created submission ID: ([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}).*/\1/p' <<<"$out" | head -n 1)
  if [[ -z "$id" ]]; then
    [[ -z "$out" ]] || echo "$out" >&2
    die "submit: no submission ID found in rcodesign notary-submit output"
  fi
  echo "$id"
}

cmd_finish() {
  local id="" timeout="45m" key="" key_id="" issuer=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --id) id=${2:?"--id needs a value"}; shift 2 ;;
      --timeout) timeout=${2:?"--timeout needs a value"}; shift 2 ;;
      --key) key=${2:?"--key needs a value"}; shift 2 ;;
      --key-id) key_id=${2:?"--key-id needs a value"}; shift 2 ;;
      --issuer) issuer=${2:?"--issuer needs a value"}; shift 2 ;;
      *) die "finish: unknown option $1" ;;
    esac
  done
  need_args finish id key key_id issuer
  [[ -f "$key" ]] || die "finish: $key does not exist"
  need_cmd "$RCODESIGN"

  local timeout_secs
  timeout_secs=$(parse_duration_seconds "$timeout")
  [[ "$timeout_secs" -gt 0 ]] || die "finish: --timeout must be greater than zero"

  umask 077
  TMP_WORK=$(mktemp -d "${TMPDIR:-/tmp}/ps-finish.XXXXXX")

  local api_key_json="$TMP_WORK/api-key.json"
  encode_api_key "$api_key_json" "$issuer" "$key_id" "$key"

  if ! "$RCODESIGN" notary-wait --api-key-file "$api_key_json" --max-wait-seconds "$timeout_secs" "$id" >&2; then
    echo "macsign.sh: finish: notary-wait failed for submission $id" >&2
    "$RCODESIGN" notary-log --api-key-file "$api_key_json" "$id" >&2 || true
    exit 1
  fi

  local log_json=""
  if ! log_json=$("$RCODESIGN" notary-log --api-key-file "$api_key_json" "$id"); then
    die "finish: failed to fetch notary log for submission $id"
  fi

  local status=""
  status=$(json_status <<<"$log_json" 2>/dev/null) || status="unknown"
  if [[ "$status" != "Accepted" ]]; then
    echo "macsign.sh: finish: submission $id status is ${status:-unknown}, not Accepted; notary log follows" >&2
    echo "$log_json" >&2
    exit 1
  fi

  echo "notarized submission $id"
}

if [[ $# -eq 0 ]]; then
  usage >&2
  exit 2
fi
sub=$1
shift
case "$sub" in
  -h|--help|help) usage ;;
  sign) cmd_sign "$@" ;;
  submit) cmd_submit "$@" ;;
  finish) cmd_finish "$@" ;;
  *) echo "macsign.sh: unknown subcommand $sub" >&2; usage >&2; exit 2 ;;
esac
