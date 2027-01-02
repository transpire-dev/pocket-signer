#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# build-xcframework.sh — Build PocketSignerCore.xcframework for iOS (device + simulator).
#
# Uses `go build -buildmode=c-archive` over ./mobile/cbridge (narrow C ABI, zero
# gomobile toolchain dependency) and packages both arm64 slices (iphoneos and
# iphonesimulator) together with mobile/cbridge/include/{pocketsigner.h,module.modulemap}
# via `xcodebuild -create-xcframework`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUTPUT_PATH="${REPO_ROOT}/build/PocketSignerCore.xcframework"
MIN_IOS_VERSION="17.0"
BUILD_TAGS="cbridge,ts_omit_ssh,ts_omit_dbus,ts_omit_c2n"
KEEP_INTERMEDIATE=0
VERBOSE=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Build PocketSignerCore.xcframework containing static Go libraries for both
iOS device (ios-arm64) and Apple Silicon iOS Simulator (ios-arm64-simulator)
using \`go build -buildmode=c-archive\` with build tags:
  ${BUILD_TAGS}

Options:
  -o, --output PATH          Output .xcframework path
                             (default: ${OUTPUT_PATH})
      --min-ios VERSION      Minimum iOS deployment target (default: ${MIN_IOS_VERSION})
      --keep-intermediate    Keep temporary build directory for inspection
  -v, --verbose              Show full go build and xcodebuild output
  -h, --help                 Show this help message

Requirements:
  - macOS with Xcode command-line tools (xcrun, xcodebuild, iphoneos & iphonesimulator SDKs)
  - Go toolchain with CGo support

Examples:
  ./scripts/build-xcframework.sh
  ./scripts/build-xcframework.sh --output /tmp/PocketSignerCore.xcframework --verbose
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--output)
            if [[ $# -lt 2 ]]; then
                echo "error: --output requires a path argument" >&2
                exit 2
            fi
            OUTPUT_PATH="$2"
            shift 2
            ;;
        --min-ios)
            if [[ $# -lt 2 ]]; then
                echo "error: --min-ios requires a version argument" >&2
                exit 2
            fi
            MIN_IOS_VERSION="$2"
            shift 2
            ;;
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

# Validate OUTPUT_PATH before touching the filesystem.
OUTPUT_PATH="${OUTPUT_PATH%/}"
OUTPUT_BASE="$(basename -- "${OUTPUT_PATH}")"
if [[ -z "${OUTPUT_PATH}" || "${OUTPUT_BASE}" != *.xcframework || "${OUTPUT_BASE}" == ".xcframework" ]]; then
    echo "error: --output must be a non-empty path ending in <name>.xcframework (got: '${OUTPUT_PATH}')" >&2
    exit 2
fi

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: required command '$1' not found in PATH" >&2
        exit 1
    fi
}

require_cmd go
require_cmd xcrun
require_cmd xcodebuild
require_cmd nm

IPHONEOS_SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
IPHONEOS_CC="$(xcrun --sdk iphoneos --find clang)"
SIM_SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"
SIM_CC="$(xcrun --sdk iphonesimulator --find clang)"

HEADERS_SRC="${REPO_ROOT}/mobile/cbridge/include"
if [[ ! -f "${HEADERS_SRC}/pocketsigner.h" || ! -f "${HEADERS_SRC}/module.modulemap" ]]; then
    echo "error: missing public C headers in ${HEADERS_SRC}" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pocketsigner-xcframework.XXXXXX")"
LOG_FILE="${WORK_DIR}/build.log"

cleanup() {
    local rc=$?
    if [[ ${rc} -ne 0 ]]; then
        echo "error: XCFramework build failed (exit ${rc}). Full log: ${LOG_FILE}" >&2
        if [[ -f "${LOG_FILE}" && ${VERBOSE} -eq 0 ]]; then
            echo "--- last 40 lines of build log ---" >&2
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

# Stage clean public headers (pocketsigner.h + module.modulemap only; never the raw cgo header).
HEADERS_STAGE="${WORK_DIR}/headers"
mkdir -p "${HEADERS_STAGE}"
cp "${HEADERS_SRC}/pocketsigner.h" "${HEADERS_SRC}/module.modulemap" "${HEADERS_STAGE}/"

# Validate pocketsigner.h syntax against both iOS SDKs before building.
run_logged "${IPHONEOS_CC}" -fsyntax-only -x c -isysroot "${IPHONEOS_SDK}" -arch arm64 \
    "-miphoneos-version-min=${MIN_IOS_VERSION}" "${HEADERS_STAGE}/pocketsigner.h"
run_logged "${SIM_CC}" -fsyntax-only -x c -isysroot "${SIM_SDK}" -arch arm64 \
    "-mios-simulator-version-min=${MIN_IOS_VERSION}" "${HEADERS_STAGE}/pocketsigner.h"

build_slice() {
    local slice_name="$1"
    local sdk_path="$2"
    local cc_path="$3"
    local min_flag="$4"
    local out_dir="${WORK_DIR}/${slice_name}"
    local out_lib="${out_dir}/libpocketsigner.a"

    mkdir -p "${out_dir}"
    echo "Building ${slice_name} (GOOS=ios GOARCH=arm64)..."

    # Wrap clang with printf '%q' quoting so SDK/Xcode paths containing spaces work safely.
    local cc_wrapper="${out_dir}/cc-wrapper.sh"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'exec %q -isysroot %q -arch arm64 %q "$@"\n' "${cc_path}" "${sdk_path}" "${min_flag}"
    } >"${cc_wrapper}"
    chmod +x "${cc_wrapper}"

    (
        cd "${REPO_ROOT}"
        run_logged env \
            GOOS=ios \
            GOARCH=arm64 \
            CGO_ENABLED=1 \
            CC="${cc_wrapper}" \
            go build \
                -buildmode=c-archive \
                -tags "${BUILD_TAGS}" \
                -trimpath \
                -o "${out_lib}" \
                ./mobile/cbridge
    )

    if [[ ! -f "${out_lib}" ]]; then
        echo "error: expected archive not produced: ${out_lib}" >&2
        exit 1
    fi

    # Verify all exported C ABI symbols declared in pocketsigner.h are present in the archive.
    local exported_syms="${out_dir}/symbols.txt"
    nm -gU "${out_lib}" >"${exported_syms}"
    local sym
    for sym in \
        _ps_free_string \
        _ps_init \
        _ps_generate_key \
        _ps_register_raw_public_key \
        _ps_register_key_metadata \
        _ps_delete_key_metadata \
        _ps_rename_key \
        _ps_list_keys \
        _ps_pair \
        _ps_list_hosts \
        _ps_unpair_host \
        _ps_sync_keys \
        _ps_poll_pending \
        _ps_prepare_swift_sign \
        _ps_approve_with_swift_signature \
        _ps_approve_with_key \
        _ps_reject \
        _ps_inspect_payload \
        _ps_argon2id_derive; do
        if ! grep -q " T ${sym}\$" "${exported_syms}"; then
            echo "error: missing exported symbol ${sym} in ${out_lib}" >&2
            exit 1
        fi
    done
}

build_slice "ios-arm64" "${IPHONEOS_SDK}" "${IPHONEOS_CC}" "-miphoneos-version-min=${MIN_IOS_VERSION}"
build_slice "ios-arm64-simulator" "${SIM_SDK}" "${SIM_CC}" "-mios-simulator-version-min=${MIN_IOS_VERSION}"

STAGED_OUTPUT="${WORK_DIR}/PocketSignerCore.xcframework"
echo "Packaging ${OUTPUT_BASE}..."
run_logged xcodebuild -create-xcframework \
    -library "${WORK_DIR}/ios-arm64/libpocketsigner.a" \
    -headers "${HEADERS_STAGE}" \
    -library "${WORK_DIR}/ios-arm64-simulator/libpocketsigner.a" \
    -headers "${HEADERS_STAGE}" \
    -output "${STAGED_OUTPUT}"

mkdir -p "$(dirname "${OUTPUT_PATH}")"
rm -rf "${OUTPUT_PATH}"
mv "${STAGED_OUTPUT}" "${OUTPUT_PATH}"

echo "Built ${OUTPUT_PATH}:"
for slice_dir in "${OUTPUT_PATH}"/ios-*; do
    slice_base="$(basename "${slice_dir}")"
    lib_size="$(du -sh "${slice_dir}/libpocketsigner.a" | awk '{print $1}')"
    echo "  - ${slice_base} (libpocketsigner.a: ${lib_size})"
done
