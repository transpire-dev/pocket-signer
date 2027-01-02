#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# test-paper-recovery-bridge.sh — Real Swift<->Go cross-language integration
# test for PSREC1 paper recovery.
#
# Builds a host-arch Go c-archive from ./mobile/cbridge, compiles PocketSignerKit
# and ios/PocketSignerApp/XCFrameworkBridge.swift into a macOS Swift test harness,
# and verifies:
#   1. Canonical Task 1 PSREC1 golden vector through real XCFrameworkBridge ->
#      C ps_argon2id_derive -> golang.org/x/crypto/argon2.
#   2. Parameter validation, passphrase mismatch rejection, buffer zeroization,
#      and serialized concurrent kdfQueue execution.
#   3. Real Swift (SwiftNativeSigner) ssh-mldsa87-p384 signing verified by Go's
#      internal/crypto.VerifySignature (with tamper-rejection negative checks).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_TAGS="cbridge,ts_omit_ssh,ts_omit_dbus,ts_omit_c2n"
KEEP_INTERMEDIATE=0
VERBOSE=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Run the real Swift<->Go PSREC1 paper recovery cross-language integration test.

Builds a host-architecture Go c-archive with tags:
  ${BUILD_TAGS}
compiles PocketSignerKit and ios/PocketSignerApp/XCFrameworkBridge.swift into a
temporary macOS executable, runs the canonical PSREC1 golden vector through the
real ps_argon2id_derive C export, signs a Go-generated OpenSSH 10.7 composite
challenge in Swift, and verifies the signature in Go using
internal/crypto.VerifySignature (via \`go test -overlay\`, leaving the repo untouched).

Options:
      --keep-intermediate  Keep temporary build/test directory for inspection
  -v, --verbose            Show full Go and Swift build/test output
  -h, --help               Show this help message

Requirements:
  - macOS 26+ (for CryptoKit MLDSA87) with Xcode command-line tools (swiftc, xcrun, nm)
  - Go toolchain with CGo support

Examples:
  ./scripts/test-paper-recovery-bridge.sh
  ./scripts/test-paper-recovery-bridge.sh --verbose --keep-intermediate
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep-intermediate)
            KEEP_INTERMEDIATE=1
            shift
            ;;
        -v|--verbose)
            VERBOSE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            echo "Run '$(basename "$0") --help' for usage." >&2
            exit 2
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: test-paper-recovery-bridge.sh requires macOS (Darwin) with CryptoKit MLDSA87" >&2
    exit 1
fi

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: required command '$1' not found in PATH" >&2
        exit 1
    fi
}

require_cmd go
require_cmd swiftc
require_cmd xcrun
require_cmd nm

HEADERS_SRC="${REPO_ROOT}/mobile/cbridge/include"
KIT_SRC_DIR="${REPO_ROOT}/ios/Packages/PocketSignerKit/Sources/PocketSignerKit"
BRIDGE_SWIFT="${REPO_ROOT}/ios/PocketSignerApp/XCFrameworkBridge.swift"

if [[ ! -f "${HEADERS_SRC}/pocketsigner.h" || ! -f "${HEADERS_SRC}/module.modulemap" ]]; then
    echo "error: missing public C headers in ${HEADERS_SRC}" >&2
    exit 1
fi
if [[ ! -d "${KIT_SRC_DIR}" ]]; then
    echo "error: missing PocketSignerKit sources at ${KIT_SRC_DIR}" >&2
    exit 1
fi
if [[ ! -f "${BRIDGE_SWIFT}" ]]; then
    echo "error: missing XCFrameworkBridge.swift at ${BRIDGE_SWIFT}" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pocketsigner-paper-bridge.XXXXXX")"
LOG_FILE="${WORK_DIR}/run.log"
touch "${LOG_FILE}"

cleanup() {
    local rc=$?
    if [[ ${rc} -ne 0 ]]; then
        echo "error: paper recovery bridge test failed (exit ${rc}). Full log: ${LOG_FILE}" >&2
        if [[ -f "${LOG_FILE}" && ${VERBOSE} -eq 0 ]]; then
            echo "--- last 40 lines of log ---" >&2
            tail -n 40 "${LOG_FILE}" >&2
        fi
        return "${rc}"
    fi
    if [[ ${KEEP_INTERMEDIATE} -eq 1 ]]; then
        echo "Kept intermediate directory: ${WORK_DIR}"
    else
        rm -rf "${WORK_DIR}"
    fi
}
trap cleanup EXIT

run_logged() {
    if [[ ${VERBOSE} -eq 1 ]]; then
        "$@" 2>&1 | tee -a "${LOG_FILE}"
    else
        "$@" >>"${LOG_FILE}" 2>&1
    fi
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '%s' "${s}"
}

# 1. Build host-architecture Go c-archive with ps_argon2id_derive.
ARCHIVE_PATH="${WORK_DIR}/libpocketsigner.a"
echo "Building host Go c-archive (cbridge)..."
(
    cd "${REPO_ROOT}"
    run_logged env CGO_ENABLED=1 go build \
        -buildmode=c-archive \
        -tags "${BUILD_TAGS}" \
        -trimpath \
        -o "${ARCHIVE_PATH}" \
        ./mobile/cbridge
)

EXPORTED_SYMS="${WORK_DIR}/symbols.txt"
nm -gU "${ARCHIVE_PATH}" >"${EXPORTED_SYMS}"
for sym in _ps_free_string _ps_argon2id_derive; do
    if ! grep -q " T ${sym}\$" "${EXPORTED_SYMS}"; then
        echo "error: missing exported symbol ${sym} in ${ARCHIVE_PATH}" >&2
        exit 1
    fi
done

# Stage only public C headers (never the raw cgo-generated header).
HEADERS_STAGE="${WORK_DIR}/headers"
mkdir -p "${HEADERS_STAGE}"
cp "${HEADERS_SRC}/pocketsigner.h" "${HEADERS_SRC}/module.modulemap" "${HEADERS_STAGE}/"

# 2. Compile PocketSignerKit sources as a static Swift 6 module for macOS.
SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
SWIFT_MOD_DIR="${WORK_DIR}/swiftmod"
mkdir -p "${SWIFT_MOD_DIR}"
KIT_SOURCES=()
while IFS= read -r -d '' f; do
    KIT_SOURCES+=("${f}")
done < <(find "${KIT_SRC_DIR}" -maxdepth 1 -name '*.swift' -print0 | sort -z)

if [[ ${#KIT_SOURCES[@]} -eq 0 ]]; then
    echo "error: no Swift source files found in ${KIT_SRC_DIR}" >&2
    exit 1
fi

echo "Building PocketSignerKit (Swift 6)..."
run_logged swiftc \
    -sdk "${SDK_PATH}" \
    -swift-version 6 \
    -module-name PocketSignerKit \
    -emit-module \
    -emit-module-path "${SWIFT_MOD_DIR}/PocketSignerKit.swiftmodule" \
    -emit-library \
    -static \
    -o "${WORK_DIR}/libPocketSignerKit.a" \
    "${KIT_SOURCES[@]}"

# 3. Write Swift harness linking XCFrameworkBridge.swift directly.
HARNESS_SWIFT="${WORK_DIR}/Harness.swift"
cat >"${HARNESS_SWIFT}" <<'EOF'
// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import PocketSignerKit

private struct SignedOutput: Codable {
    let publicKeyBlobB64: String
    let fingerprint: String
    let toSignB64: String
    let ecdsaDERB64: String?
    let ecdsaRawRSB64: String?
    let mldsa87SigB64: String?

    enum CodingKeys: String, CodingKey {
        case publicKeyBlobB64 = "public_key_blob_b64"
        case fingerprint
        case toSignB64 = "to_sign_b64"
        case ecdsaDERB64 = "ecdsa_der_b64"
        case ecdsaRawRSB64 = "ecdsa_raw_rs_b64"
        case mldsa87SigB64 = "mldsa87_sig_b64"
    }
}

private enum HarnessError: Error, CustomStringConvertible {
    case usage
    case unsupportedOS
    case assertionFailed(String)

    var description: String {
        switch self {
        case .usage:
            return "usage: harness <prep.json> <signed.json>"
        case .unsupportedOS:
            return "macOS 26+ is required for CryptoKit MLDSA87"
        case .assertionFailed(let message):
            return "assertion failed: \(message)"
        }
    }
}

private func hexData(_ hex: String) throws -> Data {
    let chars = Array(hex)
    guard chars.count % 2 == 0 else {
        throw HarnessError.assertionFailed("odd hex string length")
    }
    var out = Data(capacity: chars.count / 2)
    var i = 0
    while i < chars.count {
        let pair = String(chars[i..<(i + 2)])
        guard let byte = UInt8(pair, radix: 16) else {
            throw HarnessError.assertionFailed("invalid hex byte '\(pair)'")
        }
        out.append(byte)
        i += 2
    }
    return out
}

private func expectEqual<T: Equatable>(_ got: T, _ want: T, _ label: String) throws {
    guard got == want else {
        throw HarnessError.assertionFailed("\(label): got \(got), want \(want)")
    }
}

@main
enum PaperRecoveryBridgeHarness {
    static func main() async {
        do {
            try await run()
        } catch {
            fputs("FAIL: \(error)\n", stderr)
            exit(1)
        }
    }

    static func run() async throws {
        guard CommandLine.arguments.count == 3 else {
            throw HarnessError.usage
        }
        guard #available(macOS 26.0, *) else {
            throw HarnessError.unsupportedOS
        }

        let prepURL = URL(fileURLWithPath: CommandLine.arguments[1])
        let signedURL = URL(fileURLWithPath: CommandLine.arguments[2])

        // Canonical Task 1 golden vector constants from internal/crypto/paper_recovery_vector_test.go.
        let goldenPassphrase = "correct horse battery staple"
        let wantPSREC1 = "PSREC1QYP3QPQDR3F3WQQPQGPSGPGXQUYQJZSTPSXSURCSZYFPX9Q4ZCT3SXG6RVWP68SLXZ68QW"
        let wantSalt16 = try hexData("95f756a130e8dfe2e3c6387db7d3ef81")
        let wantStretched32 = try hexData("6bb2085a9ea8a1513fa946f5c54368cfe5030932a663d9fbcc8829f4f86ae299")
        let wantMLDSA87Seed = try hexData("1c7fe8931386f6a0254e2e8495d6059eb5bea956c6529b1d564a6e9c4101b5d5")
        let wantP384Scalar = try hexData("7de44575f8bab6abe6a62889d62c7d903e0fac779f5180a97a89aca966eac38f22515b115cb3f6e48bcb689c0b399a44")
        let wantPubKeyCheck = try hexData("0d1c5317")
        let wantPubKeyBlobLen = 2717
        let wantPubBlobSHA256 = try hexData("0d1c53178d208ffcb39c4456fa5f898ae896683918133a64409d6d1c35549858")
        let wantFingerprint = "SHA256:DRxTF40gj/yznERW+l+JiuiWaDkYEzpkQJ1tHDVUmFg"

        let bridge = XCFrameworkBridge()
        let engine = PaperRecoveryDerivationEngine()
        let payload = try PaperRecoveryDerivationEngine.parseEncoded(wantPSREC1, manualEntry: false)

        // 1. Derive golden PSREC1 key through real XCFrameworkBridge -> C ps_argon2id_derive.
        var derived = try await engine.derive(
            from: payload,
            passphrase: goldenPassphrase
        ) { pw, salt, time, memoryKiB, threads in
            try await bridge.deriveArgon2idKey(
                passphrase: pw,
                salt: salt,
                time: time,
                memoryKiB: memoryKiB,
                threads: threads
            )
        }

        try expectEqual(derived.mldsa87Seed, wantMLDSA87Seed, "mldsa87Seed")
        try expectEqual(derived.p384Scalar, wantP384Scalar, "p384Scalar")
        try expectEqual(derived.pubkeyCheck, wantPubKeyCheck, "pubkeyCheck")
        try expectEqual(derived.publicKeyBlob.count, wantPubKeyBlobLen, "publicKeyBlob.count")
        try expectEqual(Data(SHA256.hash(data: derived.publicKeyBlob)), wantPubBlobSHA256, "SHA256(publicKeyBlob)")
        try expectEqual(derived.fingerprint, wantFingerprint, "fingerprint")

        // 2. Verify wrong passphrase is rejected through real ps_argon2id_derive.
        do {
            _ = try await engine.derive(
                from: payload,
                passphrase: "wrong passphrase"
            ) { pw, salt, time, memoryKiB, threads in
                try await bridge.deriveArgon2idKey(
                    passphrase: pw,
                    salt: salt,
                    time: time,
                    memoryKiB: memoryKiB,
                    threads: threads
                )
            }
            throw HarnessError.assertionFailed("wrong passphrase unexpectedly succeeded")
        } catch let error as PaperRecoveryError {
            try expectEqual(error, .passphraseMismatch, "wrong passphrase error")
        }

        // 3. Verify invalid inputs surface PocketSignerCoreError.bridgeFailure without leaking passphrase.
        let badCases: [(String, Data, Data, UInt32, UInt32, UInt8)] = [
            ("empty passphrase", Data(), wantSalt16, 3, 65_536, 4),
            ("short salt", Data(goldenPassphrase.utf8), Data(repeating: 0x01, count: 15), 3, 65_536, 4),
            ("wrong time cost", Data(goldenPassphrase.utf8), wantSalt16, 2, 65_536, 4),
            ("wrong memory", Data(goldenPassphrase.utf8), wantSalt16, 3, 32_768, 4),
            ("wrong threads", Data(goldenPassphrase.utf8), wantSalt16, 3, 65_536, 1),
        ]
        for (label, pw, salt, time, mem, threads) in badCases {
            do {
                _ = try await bridge.deriveArgon2idKey(
                    passphrase: pw,
                    salt: salt,
                    time: time,
                    memoryKiB: mem,
                    threads: threads
                )
                throw HarnessError.assertionFailed("bad case '\(label)' unexpectedly succeeded")
            } catch let error as PocketSignerCoreError {
                guard case .bridgeFailure(let message) = error else {
                    throw HarnessError.assertionFailed("bad case '\(label)' threw \(error), want bridgeFailure")
                }
                if message.contains(goldenPassphrase) {
                    throw HarnessError.assertionFailed("bad case '\(label)' leaked passphrase in error")
                }
            }
        }

        // 4. Exercise concurrent direct calls against XCFrameworkBridge.kdfQueue.
        let passData = Data(goldenPassphrase.utf8)
        try await withThrowingTaskGroup(of: Data.self) { group in
            for _ in 0..<2 {
                group.addTask {
                    try await bridge.deriveArgon2idKey(
                        passphrase: passData,
                        salt: wantSalt16,
                        time: 3,
                        memoryKiB: 65_536,
                        threads: 4
                    )
                }
            }
            for try await key in group {
                try expectEqual(key, wantStretched32, "concurrent deriveArgon2idKey")
            }
        }

        // 5. Encode recovered key material, zeroize DerivedPaperKey, and sign Go challenge.
        let signer = SwiftNativeSigner(preferSecureEnclave: false)
        let sealed = try signer.encodeRecoveredPaperMaterial(
            mldsa87Seed: derived.mldsa87Seed,
            p384Scalar: derived.p384Scalar
        )
        let publicKeyBlob = derived.publicKeyBlob
        let fingerprint = derived.fingerprint

        derived.zeroize()
        guard derived.mldsa87Seed.allSatisfy({ $0 == 0 }) else {
            throw HarnessError.assertionFailed("mldsa87Seed was not zeroized")
        }
        guard derived.p384Scalar.allSatisfy({ $0 == 0 }) else {
            throw HarnessError.assertionFailed("p384Scalar was not zeroized")
        }

        let prepData = try Data(contentsOf: prepURL)
        let prep = try JSONDecoder().decode(SwiftSignPrep.self, from: prepData)
        let submission = try signer.sign(
            prep: prep,
            storedMaterial: sealed,
            expectedProvenance: .paperRecovery,
            authContext: nil
        )

        let output = SignedOutput(
            publicKeyBlobB64: publicKeyBlob.base64EncodedString(),
            fingerprint: fingerprint,
            toSignB64: prep.toSignB64,
            ecdsaDERB64: submission.ecdsaDERB64,
            ecdsaRawRSB64: submission.ecdsaRawRSB64,
            mldsa87SigB64: submission.mldsa87SigB64
        )
        let encoded = try JSONEncoder().encode(output)
        try encoded.write(to: signedURL, options: .atomic)
        print("Swift harness OK: golden PSREC1 vector, error/concurrency checks, zeroization, and ssh-mldsa87-p384 sign passed.")
    }
}
EOF

HARNESS_BIN="${WORK_DIR}/paper-recovery-bridge-harness"
echo "Compiling Swift bridge harness (with XCFrameworkBridge.swift)..."
run_logged swiftc \
    -sdk "${SDK_PATH}" \
    -swift-version 6 \
    -parse-as-library \
    -I "${SWIFT_MOD_DIR}" \
    -I "${HEADERS_STAGE}" \
    "${BRIDGE_SWIFT}" \
    "${HARNESS_SWIFT}" \
    "${WORK_DIR}/libPocketSignerKit.a" \
    "${ARCHIVE_PATH}" \
    -framework CoreFoundation \
    -framework Security \
    -framework SystemConfiguration \
    -framework LocalAuthentication \
    -framework CryptoKit \
    -lresolv \
    -o "${HARNESS_BIN}"

# 4. Prepare virtual Go overlay test in internal/crypto (never modifies repo files).
GO_OVERLAY_TEST="${WORK_DIR}/paper_recovery_bridge_verify_test.go"
cat >"${GO_OVERLAY_TEST}" <<'EOF'
// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type bridgePrepPayload struct {
	RequestID      string `json:"request_id"`
	Algorithm      string `json:"algorithm"`
	KeyID          string `json:"key_id"`
	KeyFingerprint string `json:"key_fingerprint"`
	ToSignB64      string `json:"to_sign_b64"`
	MPrimeB64      string `json:"m_prime_b64"`
	MLDSAContext   string `json:"mldsa_context"`
}

type bridgeSignedPayload struct {
	PublicKeyBlobB64 string `json:"public_key_blob_b64"`
	Fingerprint      string `json:"fingerprint"`
	ToSignB64        string `json:"to_sign_b64"`
	ECDSADERB64      string `json:"ecdsa_der_b64"`
	ECDSARawRSB64    string `json:"ecdsa_raw_rs_b64"`
	MLDSA87SigB64    string `json:"mldsa87_sig_b64"`
}

func TestPSREC1BridgePrep(t *testing.T) {
	outPath := os.Getenv("PSREC1_PREP_OUT")
	if outPath == "" {
		t.Fatal("PSREC1_PREP_OUT must be set")
	}
	toSign := []byte("pocket-signer PSREC1 Swift->Go cross-language signature check")
	mPrime := CompositeMLDSA87P384Representative(toSign)
	payload := bridgePrepPayload{
		RequestID:      "bridge-test-1",
		Algorithm:      AlgoMLDSA87P384,
		KeyID:          "paper-bridge-test",
		KeyFingerprint: "SHA256:DRxTF40gj/yznERW+l+JiuiWaDkYEzpkQJ1tHDVUmFg",
		ToSignB64:      base64.StdEncoding.EncodeToString(toSign),
		MPrimeB64:      base64.StdEncoding.EncodeToString(mPrime),
		MLDSAContext:   MLDSA87P384Context,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal prep: %v", err)
	}
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		t.Fatalf("write prep: %v", err)
	}
}

func TestPSREC1BridgeVerify(t *testing.T) {
	const (
		wantPubKeyBlobLen = 2717
		wantPubBlobSHA256 = "0d1c53178d208ffcb39c4456fa5f898ae896683918133a64409d6d1c35549858"
		wantFingerprint   = "SHA256:DRxTF40gj/yznERW+l+JiuiWaDkYEzpkQJ1tHDVUmFg"
	)
	inPath := os.Getenv("PSREC1_SIGNED_IN")
	if inPath == "" {
		t.Fatal("PSREC1_SIGNED_IN must be set")
	}
	raw, err := os.ReadFile(inPath)
	if err != nil {
		t.Fatalf("read signed payload: %v", err)
	}
	var signed bridgeSignedPayload
	if err := json.Unmarshal(raw, &signed); err != nil {
		t.Fatalf("json.Unmarshal signed payload: %v", err)
	}

	pubBlob, err := base64.StdEncoding.DecodeString(signed.PublicKeyBlobB64)
	if err != nil {
		t.Fatalf("decode public_key_blob_b64: %v", err)
	}
	if len(pubBlob) != wantPubKeyBlobLen {
		t.Fatalf("len(pubBlob) = %d, want %d", len(pubBlob), wantPubKeyBlobLen)
	}
	pubSum := sha256.Sum256(pubBlob)
	if got := hex.EncodeToString(pubSum[:]); got != wantPubBlobSHA256 {
		t.Fatalf("SHA256(pubBlob) = %s, want %s", got, wantPubBlobSHA256)
	}
	if got := FingerprintSHA256(pubBlob); got != wantFingerprint {
		t.Fatalf("FingerprintSHA256(pubBlob) = %s, want %s", got, wantFingerprint)
	}
	if signed.Fingerprint != wantFingerprint {
		t.Fatalf("signed.Fingerprint = %s, want %s", signed.Fingerprint, wantFingerprint)
	}

	algo, fp, err := ParsePublicKeyBlob(pubBlob)
	if err != nil {
		t.Fatalf("ParsePublicKeyBlob: %v", err)
	}
	if algo != AlgoMLDSA87P384 || fp != wantFingerprint {
		t.Fatalf("ParsePublicKeyBlob = (%s, %s), want (%s, %s)", algo, fp, AlgoMLDSA87P384, wantFingerprint)
	}

	toSign, err := base64.StdEncoding.DecodeString(signed.ToSignB64)
	if err != nil {
		t.Fatalf("decode to_sign_b64: %v", err)
	}
	const wantToSign = "pocket-signer PSREC1 Swift->Go cross-language signature check"
	if !bytes.Equal(toSign, []byte(wantToSign)) {
		t.Fatalf("toSign = %q, want %q", toSign, wantToSign)
	}
	var ecdsaDER, ecdsaRawRS []byte
	if signed.ECDSADERB64 != "" {
		ecdsaDER, err = base64.StdEncoding.DecodeString(signed.ECDSADERB64)
		if err != nil {
			t.Fatalf("decode ecdsa_der_b64: %v", err)
		}
	}
	if signed.ECDSARawRSB64 != "" {
		ecdsaRawRS, err = base64.StdEncoding.DecodeString(signed.ECDSARawRSB64)
		if err != nil {
			t.Fatalf("decode ecdsa_raw_rs_b64: %v", err)
		}
	}
	mldsaSig, err := base64.StdEncoding.DecodeString(signed.MLDSA87SigB64)
	if err != nil {
		t.Fatalf("decode mldsa87_sig_b64: %v", err)
	}

	sig, err := AssembleSwiftSignature(AlgoMLDSA87P384, ecdsaDER, ecdsaRawRS, mldsaSig)
	if err != nil {
		t.Fatalf("AssembleSwiftSignature: %v", err)
	}
	if err := VerifySignature(pubBlob, toSign, sig); err != nil {
		t.Fatalf("VerifySignature failed on Swift signature: %v", err)
	}

	// Negative checks: any mutation to message, ML-DSA-87 sig, or ECDSA sig must fail verification.
	badMsg := append([]byte(nil), toSign...)
	badMsg[0] ^= 0x01
	if err := VerifySignature(pubBlob, badMsg, sig); err == nil {
		t.Fatal("VerifySignature accepted tampered message")
	}

	badMLDSA := append([]byte(nil), mldsaSig...)
	badMLDSA[0] ^= 0x01
	badMLDSASig, err := AssembleSwiftSignature(AlgoMLDSA87P384, ecdsaDER, ecdsaRawRS, badMLDSA)
	if err != nil {
		t.Fatalf("AssembleSwiftSignature(badMLDSA): %v", err)
	}
	if err := VerifySignature(pubBlob, toSign, badMLDSASig); err == nil {
		t.Fatal("VerifySignature accepted tampered ML-DSA-87 signature")
	}

	if len(ecdsaRawRS) > 0 {
		badECDSA := append([]byte(nil), ecdsaRawRS...)
		badECDSA[0] ^= 0x01
		badECDSASig, err := AssembleSwiftSignature(AlgoMLDSA87P384, nil, badECDSA, mldsaSig)
		if err != nil {
			t.Fatalf("AssembleSwiftSignature(badECDSA): %v", err)
		}
		if err := VerifySignature(pubBlob, toSign, badECDSASig); err == nil {
			t.Fatal("VerifySignature accepted tampered ECDSA raw r||s signature")
		}
	}
	if len(ecdsaDER) > 0 {
		badDER := append([]byte(nil), ecdsaDER...)
		badDER[len(badDER)-1] ^= 0x01
		badDERSig, err := AssembleSwiftSignature(AlgoMLDSA87P384, badDER, nil, mldsaSig)
		if err == nil && VerifySignature(pubBlob, toSign, badDERSig) == nil {
			t.Fatal("AssembleSwiftSignature and VerifySignature accepted tampered ECDSA DER signature")
		}
	}
}
EOF

VIRTUAL_TEST_PATH="${REPO_ROOT}/internal/crypto/paper_recovery_bridge_verify_test.go"
OVERLAY_JSON="${WORK_DIR}/overlay.json"
printf '{"Replace":{"%s":"%s"}}\n' \
    "$(json_escape "${VIRTUAL_TEST_PATH}")" \
    "$(json_escape "${GO_OVERLAY_TEST}")" >"${OVERLAY_JSON}"

PREP_JSON="${WORK_DIR}/prep.json"
SIGNED_JSON="${WORK_DIR}/signed.json"

echo "Generating Go composite signature challenge..."
(
    cd "${REPO_ROOT}"
    run_logged env PSREC1_PREP_OUT="${PREP_JSON}" \
        go test -overlay "${OVERLAY_JSON}" -run '^TestPSREC1BridgePrep$' ./internal/crypto
)

echo "Running Swift harness (real ps_argon2id_derive + PSREC1 + ssh-mldsa87-p384 sign)..."
run_logged "${HARNESS_BIN}" "${PREP_JSON}" "${SIGNED_JSON}"

echo "Verifying Swift signature in Go (internal/crypto.VerifySignature)..."
(
    cd "${REPO_ROOT}"
    run_logged env PSREC1_SIGNED_IN="${SIGNED_JSON}" \
        go test -overlay "${OVERLAY_JSON}" -run '^TestPSREC1BridgeVerify$' ./internal/crypto
)

echo "PASS: PSREC1 golden vector (SHA256:DRxTF40gj/yznERW+l+JiuiWaDkYEzpkQJ1tHDVUmFg, 2717-byte pubKeyBlob) and Swift->Go ssh-mldsa87-p384 signature verified."
