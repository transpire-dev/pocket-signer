#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# Automated tests for deploy/release/ scripts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CHECK="${REPO_ROOT}/deploy/release/check-inputs.sh"
PACKAGE="${REPO_ROOT}/deploy/release/package.sh"
MACSIGN="${REPO_ROOT}/deploy/release/macsign.sh"
INSTALL_RCODESIGN="${REPO_ROOT}/deploy/release/install-rcodesign.sh"
RENDER_FORMULA="${REPO_ROOT}/deploy/release/render-homebrew-formula.sh"
UPDATE_TAP="${REPO_ROOT}/deploy/release/update-homebrew-tap.sh"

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

# render-homebrew-formula.sh tests
bash -n "$RENDER_FORMULA"
"$RENDER_FORMULA" --help >/dev/null

FORMULA_OUT="${TMPDIR_TEST}/Formula/pocket-signer.rb"
"$RENDER_FORMULA" --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --out "$FORMULA_OUT"
[[ -f "$FORMULA_OUT" ]] || { echo "FAIL: formula not created at $FORMULA_OUT" >&2; exit 1; }
if stat --version >/dev/null 2>&1; then
  mode=$(stat -c '%a' "$FORMULA_OUT")
else
  mode=$(stat -f '%Lp' "$FORMULA_OUT")
fi
[[ "$mode" == "644" ]] || { echo "FAIL: expected mode 644 on $FORMULA_OUT, got $mode" >&2; exit 1; }

assert_contains() {
  local file="$1" needle="$2"
  grep -Fqx -- "$needle" "$file" || grep -Fq -- "$needle" "$file" || {
    echo "FAIL: $file missing expected text: $needle" >&2
    exit 1
  }
}

assert_contains "$FORMULA_OUT" 'class PocketSigner < Formula'
assert_contains "$FORMULA_OUT" 'homepage "https://github.com/transpire-dev/pocket-signer"'
if grep -q '^  version "' "$FORMULA_OUT"; then
  echo "FAIL: formula should omit redundant version stanza (brew audit --strict)" >&2
  exit 1
fi
assert_contains "$FORMULA_OUT" 'license "Apache-2.0"'
assert_contains "$FORMULA_OUT" 'bin.install "pocket-signer"'
assert_contains "$FORMULA_OUT" 'service do'
assert_contains "$FORMULA_OUT" 'run [opt_bin/"pocket-signer", "agent"]'
assert_contains "$FORMULA_OUT" 'keep_alive true'
assert_contains "$FORMULA_OUT" 'log_path var/"log/pocket-signer.log"'
assert_contains "$FORMULA_OUT" 'error_log_path var/"log/pocket-signer.log"'
assert_contains "$FORMULA_OUT" 'def caveats'
assert_contains "$FORMULA_OUT" 'brew services start pocket-signer'
assert_contains "$FORMULA_OUT" '~/.config/pocket-signer/agent.sock'
assert_contains "$FORMULA_OUT" 'export SSH_AUTH_SOCK="$HOME/.config/pocket-signer/agent.sock"'
assert_contains "$FORMULA_OUT" 'test do'
assert_contains "$FORMULA_OUT" 'assert_match "pocket-signer v#{version}", shell_output("#{bin}/pocket-signer version")'

for target in darwin-arm64 darwin-amd64 linux-amd64 linux-arm64; do
  want_sha=$(awk -v f="pocket-signer-v0.1.2-${target}.tar.gz" '$2 == f { print $1 }' "$WORK/dist/release/SHA256SUMS")
  assert_contains "$FORMULA_OUT" "https://github.com/transpire-dev/pocket-signer/releases/download/v0.1.2/pocket-signer-v0.1.2-${target}.tar.gz"
  assert_contains "$FORMULA_OUT" "sha256 \"${want_sha}\""
done

if command -v ruby >/dev/null 2>&1; then
  ruby -c "$FORMULA_OUT" >/dev/null
fi

# Review Focus: CRLF SHA256SUMS produces identical output with no \r bytes
CRLF_SUMS="${TMPDIR_TEST}/SHA256SUMS.crlf"
awk '{ printf "%s\r\n", $0 }' "$WORK/dist/release/SHA256SUMS" > "$CRLF_SUMS"
FORMULA_CRLF="${TMPDIR_TEST}/pocket-signer-crlf.rb"
"$RENDER_FORMULA" --version "v0.1.2" --checksums "$CRLF_SUMS" --out "$FORMULA_CRLF"
cmp -s "$FORMULA_OUT" "$FORMULA_CRLF" || {
  echo "FAIL: CRLF SHA256SUMS produced different formula output" >&2
  exit 1
}
if LC_ALL=C grep -q $'\r' "$FORMULA_CRLF"; then
  echo "FAIL: rendered formula contains CR bytes" >&2
  exit 1
fi

assert_render_fail() {
  local label="$1"
  local want_err="$2"
  shift 2
  local out
  if out=$("$RENDER_FORMULA" "$@" 2>&1); then
    echo "FAIL: render-homebrew-formula.sh expected failure for ${label}, succeeded with: ${out}" >&2
    exit 1
  fi
  grep -Fq -- "$want_err" <<<"$out" || {
    echo "FAIL: render-homebrew-formula.sh (${label}) expected error containing '${want_err}', got: ${out}" >&2
    exit 1
  }
}

assert_render_fail "prerelease version" "not a stable vX.Y.Z release tag" --version "v0.1.2-beta.1" --checksums "$WORK/dist/release/SHA256SUMS"
assert_render_fail "missing v prefix" "not a stable vX.Y.Z release tag" --version "0.1.2" --checksums "$WORK/dist/release/SHA256SUMS"

MISSING_SUMS="${TMPDIR_TEST}/SHA256SUMS.missing"
grep -v 'linux-arm64' "$WORK/dist/release/SHA256SUMS" > "$MISSING_SUMS"
assert_render_fail "missing target" "missing checksum entry for pocket-signer-v0.1.2-linux-arm64.tar.gz" --version "v0.1.2" --checksums "$MISSING_SUMS"

DUP_SUMS="${TMPDIR_TEST}/SHA256SUMS.dup"
cp "$WORK/dist/release/SHA256SUMS" "$DUP_SUMS"
head -n 1 "$WORK/dist/release/SHA256SUMS" >> "$DUP_SUMS"
assert_render_fail "duplicate target" "expected 1 checksum entry" --version "v0.1.2" --checksums "$DUP_SUMS"

UPPER_SUMS="${TMPDIR_TEST}/SHA256SUMS.upper"
awk '{ print toupper($1) "  " $2 }' "$WORK/dist/release/SHA256SUMS" > "$UPPER_SUMS"
assert_render_fail "uppercase sha256" "invalid SHA-256 digest" --version "v0.1.2" --checksums "$UPPER_SUMS"

SHORT_SUMS="${TMPDIR_TEST}/SHA256SUMS.short"
sed 's/^[0-9a-f]\{64\}/deadbeef/' "$WORK/dist/release/SHA256SUMS" > "$SHORT_SUMS"
assert_render_fail "short sha256" "invalid SHA-256 digest" --version "v0.1.2" --checksums "$SHORT_SUMS"

# update-homebrew-tap.sh tests
bash -n "$UPDATE_TAP"
"$UPDATE_TAP" --help >/dev/null

BARE_TAP="${TMPDIR_TEST}/homebrew-tap.git"
SEED_CLONE="${TMPDIR_TEST}/seed-tap"
git init --bare -q -b main "$BARE_TAP"
git init -q -b main "$SEED_CLONE"
git -C "$SEED_CLONE" remote add origin "file://${BARE_TAP}"
printf '# transpire-dev/homebrew-tap\n' > "$SEED_CLONE/README.md"
git -C "$SEED_CLONE" add README.md
git -C "$SEED_CLONE" -c user.name='test' -c user.email='test@example.com' commit -q -m "docs: initialize tap"
git -C "$SEED_CLONE" push -q origin main

# Initial push creates Formula/pocket-signer.rb on main
"$UPDATE_TAP" --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-url "file://${BARE_TAP}" >/dev/null

tap_head_1=$(git -C "$BARE_TAP" rev-parse main)
tap_subj_1=$(git -C "$BARE_TAP" log -n 1 --format=%s main)
[[ "$tap_subj_1" == "pocket-signer: update formula to v0.1.2" ]] || {
  echo "FAIL: unexpected commit subject: $tap_subj_1" >&2
  exit 1
}
git -C "$BARE_TAP" show main:Formula/pocket-signer.rb > "${TMPDIR_TEST}/tap-formula-1.rb"
cmp -s "$FORMULA_OUT" "${TMPDIR_TEST}/tap-formula-1.rb" || {
  echo "FAIL: pushed Formula/pocket-signer.rb differs from rendered formula" >&2
  exit 1
}

# Review Focus: idempotent re-run leaves HEAD unchanged
noop_out=$("$UPDATE_TAP" --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-url "file://${BARE_TAP}")
tap_head_2=$(git -C "$BARE_TAP" rev-parse main)
[[ "$tap_head_1" == "$tap_head_2" ]] || {
  echo "FAIL: idempotent re-run created an unexpected commit ($tap_head_1 -> $tap_head_2)" >&2
  exit 1
}
grep -Fq "already up to date" <<<"$noop_out" || {
  echo "FAIL: idempotent re-run output missing 'already up to date': $noop_out" >&2
  exit 1
}

# Upgrading to v0.1.3 pushes a new commit with updated version
SUMS_013="${TMPDIR_TEST}/SHA256SUMS.013"
sed 's/v0\.1\.2/v0.1.3/g' "$WORK/dist/release/SHA256SUMS" > "$SUMS_013"
"$UPDATE_TAP" --version "v0.1.3" --checksums "$SUMS_013" --tap-url "file://${BARE_TAP}" >/dev/null

tap_head_3=$(git -C "$BARE_TAP" rev-parse main)
[[ "$tap_head_3" != "$tap_head_2" ]] || {
  echo "FAIL: v0.1.3 update did not advance main" >&2
  exit 1
}
tap_subj_3=$(git -C "$BARE_TAP" log -n 1 --format=%s main)
[[ "$tap_subj_3" == "pocket-signer: update formula to v0.1.3" ]] || {
  echo "FAIL: unexpected v0.1.3 commit subject: $tap_subj_3" >&2
  exit 1
}
git -C "$BARE_TAP" show main:Formula/pocket-signer.rb > "${TMPDIR_TEST}/tap-formula-3.rb"
assert_contains "${TMPDIR_TEST}/tap-formula-3.rb" 'releases/download/v0.1.3/pocket-signer-v0.1.3-darwin-arm64.tar.gz'

assert_update_fail() {
  local label="$1"
  local tok="$2"
  local want_err="$3"
  shift 3
  local out
  if out=$(HOMEBREW_TAP_TOKEN="$tok" "$UPDATE_TAP" "$@" 2>&1); then
    echo "FAIL: update-homebrew-tap.sh expected failure for ${label}, succeeded with: ${out}" >&2
    exit 1
  fi
  grep -Fq -- "$want_err" <<<"$out" || {
    echo "FAIL: update-homebrew-tap.sh (${label}) expected error containing '${want_err}', got: ${out}" >&2
    exit 1
  }
  if [[ -n ${tok//[[:space:]]/} ]] && grep -Fq -- "$tok" <<<"$out"; then
    echo "FAIL: update-homebrew-tap.sh (${label}) leaked HOMEBREW_TAP_TOKEN" >&2
    exit 1
  fi
}

# Review Focus: fail closed on missing/whitespace/newline token, bad URLs, and invalid flags
assert_update_fail "empty token" "" "HOMEBREW_TAP_TOKEN environment variable is required" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-repo transpire-dev/homebrew-tap
assert_update_fail "whitespace token" $'   \t\n' "HOMEBREW_TAP_TOKEN environment variable is required" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-repo transpire-dev/homebrew-tap
assert_update_fail "newline token" $'tok-line1\ntok-line2' "must not contain newline characters" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-repo transpire-dev/homebrew-tap
assert_update_fail "non-loopback http URL" "dummy-token" "refusing insecure non-loopback http:// tap URL" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-url "http://example.com/tap.git"
assert_update_fail "uppercase non-loopback HTTP URL" "dummy-token" "refusing insecure non-loopback http:// tap URL" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-url "HTTP://example.com/tap.git"
assert_update_fail "loopback userinfo confusion" "dummy-token" "refusing insecure non-loopback http:// tap URL" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-url "http://127.0.0.1:8080@evil.com/tap.git"
assert_update_fail "uppercase HTTPS without token" "" "HOMEBREW_TAP_TOKEN environment variable is required" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-url "HTTPS://github.com/transpire-dev/homebrew-tap.git"
assert_update_fail "empty explicit --tap-url" "dummy-token" "--tap-url must not be empty" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-url ""
assert_update_fail "mutually exclusive tap flags" "" "--tap-repo and --tap-url are mutually exclusive" \
  --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-repo transpire-dev/homebrew-tap --tap-url "file://${BARE_TAP}"

# Review Focus: 88-char token base64 single-line header auth over real git HTTP
LONG_TOKEN="github_pat_11AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
AUTH_PORT_FILE="${TMPDIR_TEST}/http.port"
AUTH_HDR_FILE="${TMPDIR_TEST}/http.auth"
python3 - "$AUTH_PORT_FILE" "$AUTH_HDR_FILE" <<'PYEOF' &
import http.server, sys
port_file, hdr_file = sys.argv[1], sys.argv[2]
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(hdr_file, "w") as f:
            f.write(self.headers.get("Authorization", ""))
        self.send_response(403)
        self.end_headers()
    def log_message(self, format, *args):
        pass
srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
srv.timeout = 5
with open(port_file, "w") as f:
    f.write(str(srv.server_address[1]))
srv.handle_request()
srv.server_close()
PYEOF
HTTP_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [[ -s "$AUTH_PORT_FILE" ]] && break
  sleep 0.1
done
[[ -s "$AUTH_PORT_FILE" ]] || { kill "$HTTP_PID" 2>/dev/null || true; echo "FAIL: local HTTP listener failed to start" >&2; exit 1; }
AUTH_PORT=$(cat "$AUTH_PORT_FILE")

http_err=""
if http_err=$(HOMEBREW_TAP_TOKEN="$LONG_TOKEN" "$UPDATE_TAP" --version "v0.1.2" --checksums "$WORK/dist/release/SHA256SUMS" --tap-url "http://127.0.0.1:${AUTH_PORT}/tap.git" 2>&1); then
  wait "$HTTP_PID" 2>/dev/null || true
  echo "FAIL: expected 403 clone failure from local HTTP listener" >&2
  exit 1
fi
wait "$HTTP_PID" 2>/dev/null || true

if grep -Fq "$LONG_TOKEN" <<<"$http_err"; then
  echo "FAIL: update-homebrew-tap.sh leaked HOMEBREW_TAP_TOKEN in error output" >&2
  exit 1
fi
if ! grep -Fq "403" <<<"$http_err"; then
  echo "FAIL: expected HTTP 403 error from local HTTP listener, got: $http_err" >&2
  exit 1
fi
want_b64=$(printf 'x-access-token:%s' "$LONG_TOKEN" | base64 | tr -d '\r\n')
got_hdr=$(cat "$AUTH_HDR_FILE")
got_scheme=${got_hdr%% *}
got_b64=${got_hdr#* }
if [[ "$(printf '%s' "$got_scheme" | tr '[:upper:]' '[:lower:]')" != "basic" || "$got_b64" != "$want_b64" ]]; then
  echo "FAIL: git HTTP Authorization header mismatch (scheme='${got_scheme}', len=${#got_b64}, want_len=${#want_b64})" >&2
  exit 1
fi

# release.yml publish job Homebrew wiring checks
RELEASE_YML="${REPO_ROOT}/.github/workflows/release.yml"
if command -v ruby >/dev/null 2>&1; then
  ruby -ryaml -e '
    doc = YAML.load_file(ARGV[0])
    steps = doc.fetch("jobs").fetch("publish").fetch("steps")
    names = steps.map { |s| s["name"] }
    check_idx = names.index("Check Homebrew tap credentials")
    push_idx = names.index("Push tag")
    pub_idx = names.index("Publish GitHub Release")
    tap_idx = names.index("Update Homebrew tap")

    abort("missing Check Homebrew tap credentials step") unless check_idx
    abort("missing Update Homebrew tap step") unless tap_idx
    abort("Check Homebrew tap credentials must precede Push tag") unless check_idx < push_idx
    abort("Update Homebrew tap must follow Publish GitHub Release") unless tap_idx > pub_idx

    check_step = steps[check_idx]
    tap_step = steps[tap_idx]
    want_if = "${{ steps.channel.outputs.latest == \x27true\x27 }}"
    abort("check step must be gated on stable releases") unless check_step["if"] == want_if
    abort("tap step must be gated on stable releases") unless tap_step["if"] == want_if
    abort("check step must read HOMEBREW_TAP_TOKEN") unless check_step.dig("env", "HOMEBREW_TAP_TOKEN") == "${{ secrets.HOMEBREW_TAP_TOKEN }}"
    abort("check step must reject newline characters in HOMEBREW_TAP_TOKEN") unless check_step["run"].to_s.include?("\\n") && check_step["run"].to_s.include?("\\r")
    abort("tap step must read HOMEBREW_TAP_TOKEN") unless tap_step.dig("env", "HOMEBREW_TAP_TOKEN") == "${{ secrets.HOMEBREW_TAP_TOKEN }}"
    abort("tap step must invoke update-homebrew-tap.sh") unless tap_step["run"].to_s.include?("deploy/release/update-homebrew-tap.sh")
  ' "$RELEASE_YML"
fi

echo "OK: deploy/release script tests passed."
