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
INSTALL_RCODESIGN="${REPO_ROOT}/deploy/release/install-rcodesign.sh"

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

# macsign.sh & install-rcodesign.sh --help & syntax
bash -n "$MACSIGN"
"$MACSIGN" --help >/dev/null
bash -n "$INSTALL_RCODESIGN"
"$INSTALL_RCODESIGN" --help >/dev/null

# install-rcodesign.sh rejects tampered tarball (SHA-256 mismatch)
case "$(uname -s):$(uname -m)" in
  Linux:x86_64)  TEST_TARGET="x86_64-unknown-linux-musl" ;;
  Linux:aarch64|Linux:arm64) TEST_TARGET="aarch64-unknown-linux-musl" ;;
  Darwin:arm64)  TEST_TARGET="aarch64-apple-darwin" ;;
  Darwin:x86_64) TEST_TARGET="x86_64-apple-darwin" ;;
  *) echo "FAIL: unsupported test host $(uname -s):$(uname -m)" >&2; exit 1 ;;
esac
TAMPER_SRC="${TMPDIR_TEST}/tamper-src"
TAMPER_DST="${TMPDIR_TEST}/tamper-dst"
mkdir -p "$TAMPER_SRC/pkg" "$TAMPER_DST"
printf '#!/bin/sh\necho fake\n' > "$TAMPER_SRC/pkg/rcodesign"
tar -czf "$TAMPER_SRC/apple-codesign-0.29.0-${TEST_TARGET}.tar.gz" -C "$TAMPER_SRC" pkg
if out=$("$INSTALL_RCODESIGN" --dest "$TAMPER_DST" --source-dir "$TAMPER_SRC" 2>&1); then
  echo "FAIL: install-rcodesign.sh accepted tampered tarball: $out" >&2
  exit 1
fi
[[ ! -e "$TAMPER_DST/rcodesign" ]] || {
  echo "FAIL: install-rcodesign.sh left rcodesign binary after SHA-256 failure" >&2
  exit 1
}

# Build a tiny real Go binary so macsign.sh sign exercises real `go version -m`
GOBIN_SRC="${TMPDIR_TEST}/gobin"
mkdir -p "$GOBIN_SRC"
cat > "$GOBIN_SRC/go.mod" <<'EOF'
module example.invalid/smokebin

go 1.21
EOF
cat > "$GOBIN_SRC/main.go" <<'EOF'
package main

func main() {}
EOF
mkdir -p "${TMPDIR_TEST}/signed/darwin-arm64" "${TMPDIR_TEST}/signed/darwin-amd64"
(cd "$GOBIN_SRC" && CGO_ENABLED=0 go build -o "${TMPDIR_TEST}/signed/darwin-arm64/pocket-signer" .)
cp "${TMPDIR_TEST}/signed/darwin-arm64/pocket-signer" "${TMPDIR_TEST}/signed/darwin-amd64/pocket-signer"

# Fake rcodesign stub to exercise macsign.sh sign/submit/finish contracts
STUB_LOG="${TMPDIR_TEST}/rcodesign.log"
STUB_BIN="${TMPDIR_TEST}/fake-rcodesign"
cat > "$STUB_BIN" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sub="$1"
shift
printf '%s\n' "$sub $*" >> "${RCODESIGN_TEST_LOG}"

case "$sub" in
  sign)
    pw_file=""
    p12_file=""
    has_for_notarization=0
    ident=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --p12-password) echo "FAIL: secret passed via --p12-password argv" >&2; exit 9 ;;
        --p12-file) p12_file="$2"; shift 2 ;;
        --p12-password-file) pw_file="$2"; shift 2 ;;
        --for-notarization) has_for_notarization=1; shift ;;
        --binary-identifier) ident="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    [[ -f "$p12_file" ]] || { echo "missing p12 file" >&2; exit 2; }
    [[ -f "$pw_file" ]] || { echo "missing pw file" >&2; exit 2; }
    if stat -f '%Lp' "$pw_file" >/dev/null 2>&1; then
      mode=$(stat -f '%Lp' "$pw_file")
    else
      mode=$(stat -c '%a' "$pw_file")
    fi
    [[ "$mode" == "600" ]] || { echo "pw file mode $mode != 600" >&2; exit 2; }
    pw_val=$(cat "$pw_file")
    [[ "$pw_val" == "s3cr3t-p@ss" ]] || { echo "unexpected pw file content" >&2; exit 2; }
    # Confirm no trailing newline in password file
    [[ "$(wc -c < "$pw_file" | tr -d ' ')" == "${#pw_val}" ]] || { echo "pw file has trailing newline" >&2; exit 2; }
    [[ "$has_for_notarization" -eq 1 ]] || { echo "missing --for-notarization" >&2; exit 2; }
    [[ "$ident" == "dev.transpire.pocketsigner.cli" ]] || { echo "unexpected identifier $ident" >&2; exit 2; }
    printf '%s\n' "$pw_file" > "${RCODESIGN_TEST_PWFILE_RECORD}"
    if [[ "${RCODESIGN_FAIL_SIGN:-0}" == "1" ]]; then
      echo "simulated sign failure" >&2
      exit 1
    fi
    ;;
  encode-app-store-connect-api-key)
    out=""
    [[ "$1" == "-o" ]] || { echo "expected -o" >&2; exit 2; }
    out="$2"
    issuer="$3"
    key_id="$4"
    p8="$5"
    [[ -f "$p8" ]] || { echo "missing p8 file" >&2; exit 2; }
    printf '{"issuer_id":"%s","key_id":"%s"}\n' "$issuer" "$key_id" > "$out"
    printf '%s\n' "$out" > "${RCODESIGN_TEST_APIKEY_RECORD}"
    ;;
  notary-submit)
    [[ "$1" == "--api-key-file" ]] || { echo "expected --api-key-file" >&2; exit 2; }
    [[ -f "$2" ]] || { echo "missing api key json" >&2; exit 2; }
    zip_path="$3"
    [[ -f "$zip_path" ]] || { echo "missing zip $zip_path" >&2; exit 2; }
    listing=$(unzip -Z1 "$zip_path")
    grep -q 'darwin-arm64/pocket-signer$' <<<"$listing" || { echo "zip missing darwin-arm64: $listing" >&2; exit 2; }
    grep -q 'darwin-amd64/pocket-signer$' <<<"$listing" || { echo "zip missing darwin-amd64: $listing" >&2; exit 2; }
    if [[ "${RCODESIGN_SUBMIT_NO_ID:-0}" == "1" ]]; then
      echo "uploaded with no id line" >&2
      exit 0
    fi
    echo "creating Notary API submission for cli.zip" >&2
    echo "created submission ID: 2efe2717-52ef-43a5-96dc-0797e4ca1041" >&2
    echo "S3 upload completed successfully" >&2
    ;;
  notary-wait)
    [[ "$1" == "--api-key-file" ]] || { echo "expected --api-key-file" >&2; exit 2; }
    [[ -f "$2" ]] || { echo "missing api key json" >&2; exit 2; }
    [[ "$3" == "--max-wait-seconds" ]] || { echo "expected --max-wait-seconds" >&2; exit 2; }
    printf '%s\n' "$4" > "${RCODESIGN_TEST_WAIT_RECORD}"
    # Mirror real rcodesign 0.29.0: exits 0 even when Apple verdict is Invalid.
    exit 0
    ;;
  notary-log)
    [[ "$1" == "--api-key-file" ]] || { echo "expected --api-key-file" >&2; exit 2; }
    [[ -f "$2" ]] || { echo "missing api key json" >&2; exit 2; }
    if [[ "${RCODESIGN_LOG_STATUS:-Accepted}" == "Accepted" ]]; then
      printf '{"status":"Accepted","id":"%s","issues":null}\n' "$3"
    else
      printf '{"status":"%s","id":"%s","issues":[{"severity":"error","message":"bad sig"}]}\n' "${RCODESIGN_LOG_STATUS}" "$3"
    fi
    ;;
  *)
    echo "unexpected rcodesign subcommand: $sub" >&2
    exit 2
    ;;
esac
EOF
chmod +x "$STUB_BIN"

touch "${TMPDIR_TEST}/dev.p12" "${TMPDIR_TEST}/notary.p8"
PWFILE_REC="${TMPDIR_TEST}/pwfile.path"
APIKEY_REC="${TMPDIR_TEST}/apikey.path"
WAIT_REC="${TMPDIR_TEST}/wait.secs"

# macsign.sh sign success + temp password file cleaned up
: > "$STUB_LOG"
TEST_P12_PASS="s3cr3t-p@ss" \
  RCODESIGN_BIN="$STUB_BIN" \
  RCODESIGN_TEST_LOG="$STUB_LOG" \
  RCODESIGN_TEST_PWFILE_RECORD="$PWFILE_REC" \
  "$MACSIGN" sign \
    --p12 "${TMPDIR_TEST}/dev.p12" \
    --password-env TEST_P12_PASS \
    --bin "${TMPDIR_TEST}/signed/darwin-arm64/pocket-signer" \
    --bin "${TMPDIR_TEST}/signed/darwin-amd64/pocket-signer" >/dev/null
recorded_pw=$(cat "$PWFILE_REC")
[[ ! -e "$recorded_pw" ]] || { echo "FAIL: macsign.sh sign leaked temp password file $recorded_pw" >&2; exit 1; }

# macsign.sh sign failure still cleans up temp password file
if TEST_P12_PASS="s3cr3t-p@ss" \
  RCODESIGN_BIN="$STUB_BIN" \
  RCODESIGN_TEST_LOG="$STUB_LOG" \
  RCODESIGN_TEST_PWFILE_RECORD="$PWFILE_REC" \
  RCODESIGN_FAIL_SIGN=1 \
  "$MACSIGN" sign \
    --p12 "${TMPDIR_TEST}/dev.p12" \
    --password-env TEST_P12_PASS \
    --bin "${TMPDIR_TEST}/signed/darwin-arm64/pocket-signer" >/dev/null 2>&1; then
  echo "FAIL: macsign.sh sign should fail when rcodesign fails" >&2
  exit 1
fi
recorded_pw=$(cat "$PWFILE_REC")
[[ ! -e "$recorded_pw" ]] || { echo "FAIL: macsign.sh sign leaked temp password file after failure" >&2; exit 1; }

# macsign.sh submit extracts clean UUID and cleans up API key JSON
sub_id=$(
  RCODESIGN_BIN="$STUB_BIN" \
  RCODESIGN_TEST_LOG="$STUB_LOG" \
  RCODESIGN_TEST_APIKEY_RECORD="$APIKEY_REC" \
  "$MACSIGN" submit \
    --bin "${TMPDIR_TEST}/signed/darwin-arm64/pocket-signer" \
    --bin "${TMPDIR_TEST}/signed/darwin-amd64/pocket-signer" \
    --key "${TMPDIR_TEST}/notary.p8" \
    --key-id "TESTKEY123" \
    --issuer "57246542-96fe-1a63-e053-0824d011072a"
)
[[ "$sub_id" == "2efe2717-52ef-43a5-96dc-0797e4ca1041" ]] || {
  echo "FAIL: macsign.sh submit returned '$sub_id', want UUID" >&2
  exit 1
}
recorded_apikey=$(cat "$APIKEY_REC")
[[ ! -e "$recorded_apikey" ]] || { echo "FAIL: macsign.sh submit leaked API key JSON $recorded_apikey" >&2; exit 1; }

# macsign.sh submit fails closed when no submission ID is emitted
if RCODESIGN_BIN="$STUB_BIN" \
  RCODESIGN_TEST_LOG="$STUB_LOG" \
  RCODESIGN_TEST_APIKEY_RECORD="$APIKEY_REC" \
  RCODESIGN_SUBMIT_NO_ID=1 \
  "$MACSIGN" submit \
    --bin "${TMPDIR_TEST}/signed/darwin-arm64/pocket-signer" \
    --key "${TMPDIR_TEST}/notary.p8" \
    --key-id "TESTKEY123" \
    --issuer "57246542-96fe-1a63-e053-0824d011072a" >/dev/null 2>&1; then
  echo "FAIL: macsign.sh submit should fail when submission ID is missing" >&2
  exit 1
fi

# macsign.sh finish accepts Accepted status and parses --timeout 3h -> 10800
RCODESIGN_BIN="$STUB_BIN" \
  RCODESIGN_TEST_LOG="$STUB_LOG" \
  RCODESIGN_TEST_APIKEY_RECORD="$APIKEY_REC" \
  RCODESIGN_TEST_WAIT_RECORD="$WAIT_REC" \
  RCODESIGN_LOG_STATUS="Accepted" \
  "$MACSIGN" finish \
    --id "$sub_id" \
    --key "${TMPDIR_TEST}/notary.p8" \
    --key-id "TESTKEY123" \
    --issuer "57246542-96fe-1a63-e053-0824d011072a" \
    --timeout 3h >/dev/null
[[ "$(cat "$WAIT_REC")" == "10800" ]] || {
  echo "FAIL: macsign.sh finish --timeout 3h passed $(cat "$WAIT_REC"), want 10800" >&2
  exit 1
}
recorded_apikey=$(cat "$APIKEY_REC")
[[ ! -e "$recorded_apikey" ]] || { echo "FAIL: macsign.sh finish leaked API key JSON $recorded_apikey" >&2; exit 1; }

# macsign.sh finish MUST fail closed when notary-wait exits 0 but notary-log status is Invalid
if finish_err=$(
  RCODESIGN_BIN="$STUB_BIN" \
  RCODESIGN_TEST_LOG="$STUB_LOG" \
  RCODESIGN_TEST_APIKEY_RECORD="$APIKEY_REC" \
  RCODESIGN_TEST_WAIT_RECORD="$WAIT_REC" \
  RCODESIGN_LOG_STATUS="Invalid" \
  "$MACSIGN" finish \
    --id "$sub_id" \
    --key "${TMPDIR_TEST}/notary.p8" \
    --key-id "TESTKEY123" \
    --issuer "57246542-96fe-1a63-e053-0824d011072a" 2>&1
); then
  echo "FAIL: macsign.sh finish accepted Invalid notarization!" >&2
  exit 1
fi
grep -q '"bad sig"' <<<"$finish_err" || {
  echo "FAIL: macsign.sh finish did not print notary log on Invalid: $finish_err" >&2
  exit 1
}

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
