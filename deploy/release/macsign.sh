#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Sign and notarize macOS pocket-signer CLI binaries (darwin/arm64 and
# darwin/amd64) with a Developer ID Application certificate and Apple
# notarytool. Designed for GitHub Actions release runners and local debugging.
#
# Subcommands:
#   keychain-import  import a Developer ID .p12 into a throwaway keychain (CI)
#   sign             codesign one or more Mach-O CLI binaries (Hardened Runtime)
#   submit           zip signed binaries and submit to Apple notarytool (no wait)
#   finish           wait for Apple notarization to reach Accepted
#   keychain-delete  remove the throwaway keychain (CI, always)
#
# Secrets are never echoed. Passwords are read from named environment variables.
set -euo pipefail

usage() {
  cat <<'EOF'
usage: deploy/release/macsign.sh SUBCOMMAND [OPTIONS]

  keychain-import --p12 FILE --password-env VAR --keychain PATH
      Create a throwaway keychain at PATH with a random password, import the
      .p12 (password read from env var VAR), allow non-interactive codesign
      access, and prepend PATH to the user keychain search list.

  keychain-delete --keychain PATH
      Remove PATH from the user keychain search list and delete it. Succeeds
      if already absent.

  sign --identity ID [--keychain PATH] [--identifier BUNDLE_ID] --bin FILE [--bin FILE ...]
      Sign each Mach-O CLI binary with Hardened Runtime and secure timestamp,
      verify with codesign --verify --strict, and confirm `go version -m`
      still reads Go build metadata. Default identifier:
      dev.transpire.pocketsigner.cli

  submit --bin FILE [--bin FILE ...] AUTH
      Package all signed binaries into a single zip (preserving each binary's
      parent directory name so darwin-arm64/pocket-signer and
      darwin-amd64/pocket-signer coexist) and submit via `xcrun notarytool
      submit --no-wait`. Prints only the submission ID on stdout.

  finish --id SUBMISSION_ID AUTH [--timeout DURATION]
      Wait for Apple notarization (default timeout 45m). Prints the full
      notarytool log and exits 1 unless status is Accepted.

  AUTH is either --keychain-profile NAME
  or --key P8FILE --key-id ID --issuer ID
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

abs_path() {
  local dir
  dir=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || die "directory of $1 does not exist"
  echo "$dir/$(basename "$1")"
}

list_keychains() {
  security list-keychains -d user | sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//'
}

set_keychains() {
  security list-keychains -d user -s "$@"
}

auth=()
parse_auth_opt() {
  case $1 in
    --keychain-profile) profile=${2:?"--keychain-profile needs a value"}; shift_n=2 ;;
    --key) key=${2:?"--key needs a value"}; shift_n=2 ;;
    --key-id) key_id=${2:?"--key-id needs a value"}; shift_n=2 ;;
    --issuer) issuer=${2:?"--issuer needs a value"}; shift_n=2 ;;
    *) return 1 ;;
  esac
}

build_auth() {
  if [[ -n ${profile:-} ]]; then
    [[ -z ${key:-}${key_id:-}${issuer:-} ]] || die "$1: use either --keychain-profile or --key/--key-id/--issuer, not both"
    auth=(--keychain-profile "$profile")
  else
    [[ -n ${key:-}${key_id:-}${issuer:-} ]] || die "$1: give --keychain-profile NAME, or --key, --key-id and --issuer"
    need_args "$1" key key_id issuer
    [[ -f $key ]] || die "$1: $key does not exist"
    auth=(--key "$key" --key-id "$key_id" --issuer "$issuer")
  fi
}

json_field() {
  plutil -extract "$1" raw -o - -
}

cmd_keychain_import() {
  local p12= password_env= keychain=
  while [[ $# -gt 0 ]]; do
    case $1 in
      --p12) p12=${2:?"--p12 needs a value"}; shift 2 ;;
      --password-env) password_env=${2:?"--password-env needs a value"}; shift 2 ;;
      --keychain) keychain=${2:?"--keychain needs a value"}; shift 2 ;;
      *) die "keychain-import: unknown option $1" ;;
    esac
  done
  need_args keychain-import p12 password_env keychain
  [[ -f $p12 ]] || die "keychain-import: $p12 does not exist"
  [[ -n ${!password_env:-} ]] || die "keychain-import: environment variable $password_env is empty or unset"
  keychain=$(abs_path "$keychain")
  [[ ! -e $keychain ]] || die "keychain-import: $keychain already exists; run keychain-delete first"

  local kc_pass
  kc_pass=$(openssl rand -hex 24)

  if ! (
    set +x
    security create-keychain -p "$kc_pass" "$keychain" &&
      security set-keychain-settings "$keychain" &&
      security unlock-keychain -p "$kc_pass" "$keychain" &&
      security import "$p12" -k "$keychain" -P "${!password_env}" -T /usr/bin/codesign -T /usr/bin/security &&
      security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kc_pass" "$keychain" >/dev/null
  ); then
    security delete-keychain "$keychain" 2>/dev/null || true
    die "keychain-import: could not import $p12 (verify \$$password_env and .p12 file)"
  fi

  local identities
  identities=$(security find-identity -v -p codesigning "$keychain" | grep -E '^[[:space:]]*[0-9]+\)' || true)
  if [[ -z $identities ]]; then
    security delete-keychain "$keychain" 2>/dev/null || true
    die "keychain-import: $p12 holds no valid code signing identity"
  fi

  local existing=() line
  while IFS= read -r line; do
    [[ -n $line ]] && existing+=("$line")
  done < <(list_keychains)
  set_keychains "$keychain" ${existing[@]+"${existing[@]}"}

  echo "$identities"
}

cmd_keychain_delete() {
  local keychain=
  while [[ $# -gt 0 ]]; do
    case $1 in
      --keychain) keychain=${2:?"--keychain needs a value"}; shift 2 ;;
      *) die "keychain-delete: unknown option $1" ;;
    esac
  done
  need_args keychain-delete keychain
  if [[ ! -d "$(dirname "$keychain")" ]]; then
    return 0
  fi
  keychain=$(abs_path "$keychain")

  local keep=() line found=0
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    if [[ $line == "$keychain" ]]; then
      found=1
    else
      keep+=("$line")
    fi
  done < <(list_keychains)
  if ((found)); then
    set_keychains ${keep[@]+"${keep[@]}"}
  fi
  if [[ -e $keychain ]]; then
    security delete-keychain "$keychain"
  fi
}

cmd_sign() {
  local identity= keychain= identifier="dev.transpire.pocketsigner.cli"
  local bins=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --identity) identity=${2:?"--identity needs a value"}; shift 2 ;;
      --keychain) keychain=${2:?"--keychain needs a value"}; shift 2 ;;
      --identifier) identifier=${2:?"--identifier needs a value"}; shift 2 ;;
      --bin) bins+=("${2:?"--bin needs a value"}"); shift 2 ;;
      *) die "sign: unknown option $1" ;;
    esac
  done
  need_args sign identity
  [[ ${#bins[@]} -gt 0 ]] || die "sign: at least one --bin FILE is required"

  local kc=()
  [[ -z $keychain ]] || kc=(--keychain "$keychain")

  local bin
  for bin in "${bins[@]}"; do
    [[ -f $bin ]] || die "sign: binary $bin does not exist"
    codesign --force --options runtime --timestamp --sign "$identity" \
      ${kc[@]+"${kc[@]}"} -i "$identifier" "$bin"
    codesign --verify --strict --verbose=2 "$bin"
    go version -m "$bin" >/dev/null || die "sign: go version -m cannot read $bin after signing"
    echo "signed $bin"
  done
}

cmd_submit() {
  local profile= key= key_id= issuer= shift_n
  local bins=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --bin) bins+=("${2:?"--bin needs a value"}"); shift 2 ;;
      *) parse_auth_opt "$@" || die "submit: unknown option $1"; shift "$shift_n" ;;
    esac
  done
  [[ ${#bins[@]} -gt 0 ]] || die "submit: at least one --bin FILE is required"
  build_auth submit

  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ps-submit.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT

  mkdir -p "$tmp/payload"
  local i=0 bin parent base dest
  for bin in "${bins[@]}"; do
    [[ -f $bin ]] || die "submit: binary $bin does not exist"
    parent=$(basename "$(cd "$(dirname "$bin")" && pwd -P)")
    base=$(basename "$bin")
    dest="$tmp/payload/${i}-${parent}"
    mkdir -p "$dest"
    cp -p "$bin" "$dest/$base"
    i=$((i + 1))
  done

  ditto -c -k --keepParent "$tmp/payload" "$tmp/cli.zip"

  local out id
  if ! out=$(xcrun notarytool submit "$tmp/cli.zip" "${auth[@]}" --no-wait --output-format json); then
    [[ -z $out ]] || echo "$out" >&2
    die "submit: notarytool submit failed"
  fi
  id=$(json_field id <<<"$out") || {
    [[ -z $out ]] || echo "$out" >&2
    die "submit: no submission id in notarytool output"
  }
  echo "$id"
}

cmd_finish() {
  local id= timeout=45m profile= key= key_id= issuer= shift_n
  while [[ $# -gt 0 ]]; do
    case $1 in
      --id) id=${2:?"--id needs a value"}; shift 2 ;;
      --timeout) timeout=${2:?"--timeout needs a value"}; shift 2 ;;
      *) parse_auth_opt "$@" || die "finish: unknown option $1"; shift "$shift_n" ;;
    esac
  done
  need_args finish id
  build_auth finish

  local out status
  out=$(xcrun notarytool wait "$id" "${auth[@]}" --timeout "$timeout" --output-format json) || true
  status=$(json_field status <<<"$out" 2>/dev/null) || status=unknown
  if [[ $status != Accepted ]]; then
    echo "macsign.sh: finish: submission $id status is $status, not Accepted; notarytool output/log follows" >&2
    [[ -z $out ]] || echo "$out" >&2
    xcrun notarytool log "$id" "${auth[@]}" >&2 || true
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
case $sub in
  -h | --help | help) usage ;;
  keychain-import) cmd_keychain_import "$@" ;;
  keychain-delete) cmd_keychain_delete "$@" ;;
  sign) cmd_sign "$@" ;;
  submit) cmd_submit "$@" ;;
  finish) cmd_finish "$@" ;;
  *) echo "macsign.sh: unknown subcommand $sub" >&2; usage >&2; exit 2 ;;
esac
