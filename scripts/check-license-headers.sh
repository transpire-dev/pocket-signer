#!/usr/bin/env bash
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
#
# check-license-headers.sh — Verify (or add) Apache-2.0 SPDX license headers
# across tracked source, script, config, plist, and SVG files.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

COPYRIGHT_HOLDER="Gavin Carothers"
COPYRIGHT_YEAR="2027"
SPDX_ID="Apache-2.0"
FIX=0
ACTIVE_TMP=""

cleanup() {
    if [[ -n "${ACTIVE_TMP}" && -f "${ACTIVE_TMP}" ]]; then
        rm -f "${ACTIVE_TMP}"
    fi
}
trap cleanup EXIT

usage() {
    cat <<EOF
Usage: $(basename "$0") [--fix] [-h|--help]

Verify that all tracked source, script, build-config, plist, entitlement,
privacy manifest, and SVG files carry a Copyright + SPDX-License-Identifier: ${SPDX_ID} header.

Options:
  --fix       Insert missing headers into tracked files in place
  -h, --help  Show this help message

Exit status:
  0  All checked files have a valid SPDX header (or were fixed with --fix)
  1  One or more files are missing the required header
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --fix)
            FIX=1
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

cd "${REPO_ROOT}"

# Collect tracked files that support license headers.
FILES=()
while IFS= read -r -d '' f; do
    case "${f}" in
        *.go|*.swift|*.h|*.modulemap|*.sh|*.xcconfig|*.yml|*.yaml|*.plist|*.entitlements|*.xcprivacy|*.svg)
            FILES+=("${f}")
            ;;
    esac
done < <(git ls-files -z)

# Also include this script if it is not yet staged.
if [[ -f "scripts/check-license-headers.sh" ]]; then
    found=0
    if [[ ${#FILES[@]} -gt 0 ]]; then
        for f in "${FILES[@]}"; do
            if [[ "${f}" == "scripts/check-license-headers.sh" ]]; then
                found=1
                break
            fi
        done
    fi
    if [[ ${found} -eq 0 ]]; then
        FILES+=("scripts/check-license-headers.sh")
    fi
fi

if [[ ${#FILES[@]} -eq 0 ]]; then
    echo "OK: no tracked files matched license header rules."
    exit 0
fi

has_header() {
    local file="$1"
    local top
    # The upstream Go bcrypt_pbkdf implementation retains its BSD license.
    if [[ "${file}" == "internal/crypto/bcrypt_pbkdf/bcrypt_pbkdf.go" ]]; then
        top="$(head -n 10 "${file}")"
        printf '%s\n' "${top}" | grep -q "Copyright 2014 The Go Authors" &&
            printf '%s\n' "${top}" | grep -q "SPDX-License-Identifier: BSD-3-Clause" &&
            [[ -f internal/crypto/bcrypt_pbkdf/LICENSE ]]
        return
    fi
    top="$(head -n 10 "${file}")"
    printf '%s\n' "${top}" | grep -q "Copyright " &&
        printf '%s\n' "${top}" | grep -q "SPDX-License-Identifier: ${SPDX_ID}"
}

add_header() {
    local file="$1"
    ACTIVE_TMP="$(mktemp "${TMPDIR:-/tmp}/license-header.XXXXXX")"

    case "${file}" in
        *.go|*.h|*.modulemap|*.xcconfig)
            {
                printf '// Copyright %s %s\n' "${COPYRIGHT_YEAR}" "${COPYRIGHT_HOLDER}"
                printf '// SPDX-License-Identifier: %s\n\n' "${SPDX_ID}"
                cat "${file}"
            } >"${ACTIVE_TMP}"
            ;;
        *.swift)
            local first_line
            first_line="$(head -n 1 "${file}")"
            if [[ "${first_line}" == "// swift-tools-version:"* ]]; then
                {
                    printf '%s\n' "${first_line}"
                    printf '// Copyright %s %s\n' "${COPYRIGHT_YEAR}" "${COPYRIGHT_HOLDER}"
                    printf '// SPDX-License-Identifier: %s\n' "${SPDX_ID}"
                    tail -n +2 "${file}"
                } >"${ACTIVE_TMP}"
            else
                {
                    printf '// Copyright %s %s\n' "${COPYRIGHT_YEAR}" "${COPYRIGHT_HOLDER}"
                    printf '// SPDX-License-Identifier: %s\n\n' "${SPDX_ID}"
                    cat "${file}"
                } >"${ACTIVE_TMP}"
            fi
            ;;
        *.sh)
            local first_line
            first_line="$(head -n 1 "${file}")"
            if [[ "${first_line}" == "#!"* ]]; then
                {
                    printf '%s\n' "${first_line}"
                    printf '# Copyright %s %s\n' "${COPYRIGHT_YEAR}" "${COPYRIGHT_HOLDER}"
                    printf '# SPDX-License-Identifier: %s\n' "${SPDX_ID}"
                    tail -n +2 "${file}"
                } >"${ACTIVE_TMP}"
            else
                {
                    printf '# Copyright %s %s\n' "${COPYRIGHT_YEAR}" "${COPYRIGHT_HOLDER}"
                    printf '# SPDX-License-Identifier: %s\n\n' "${SPDX_ID}"
                    cat "${file}"
                } >"${ACTIVE_TMP}"
            fi
            ;;
        *.yml|*.yaml)
            {
                printf '# Copyright %s %s\n' "${COPYRIGHT_YEAR}" "${COPYRIGHT_HOLDER}"
                printf '# SPDX-License-Identifier: %s\n\n' "${SPDX_ID}"
                cat "${file}"
            } >"${ACTIVE_TMP}"
            ;;
        *.plist|*.entitlements|*.xcprivacy)
            # Insert XML comment immediately before <plist (works with or without DOCTYPE/XML decl).
            awk -v year="${COPYRIGHT_YEAR}" -v holder="${COPYRIGHT_HOLDER}" -v spdx="${SPDX_ID}" '
                BEGIN { inserted = 0 }
                {
                    if (!inserted && $0 ~ /<plist([[:space:]>]|$)/) {
                        printf "<!-- Copyright %s %s. SPDX-License-Identifier: %s -->\n", year, holder, spdx
                        inserted = 1
                    }
                    print
                }
            ' "${file}" >"${ACTIVE_TMP}"
            ;;
        *.svg)
            # Insert XML comment immediately before <svg (safe even when <svg ...> spans multiple lines).
            awk -v year="${COPYRIGHT_YEAR}" -v holder="${COPYRIGHT_HOLDER}" -v spdx="${SPDX_ID}" '
                BEGIN { inserted = 0 }
                {
                    if (!inserted && $0 ~ /<svg([[:space:]>]|$)/) {
                        printf "<!-- Copyright %s %s. SPDX-License-Identifier: %s -->\n", year, holder, spdx
                        inserted = 1
                    }
                    print
                }
            ' "${file}" >"${ACTIVE_TMP}"
            ;;
        *)
            rm -f "${ACTIVE_TMP}"
            ACTIVE_TMP=""
            echo "error: unsupported file type for --fix: ${file}" >&2
            return 1
            ;;
    esac

    # Preserve original permissions when overwriting.
    cat "${ACTIVE_TMP}" >"${file}"
    rm -f "${ACTIVE_TMP}"
    ACTIVE_TMP=""
}

missing=()
fixed=0
for f in "${FILES[@]}"; do
    if ! has_header "${f}"; then
        if [[ ${FIX} -eq 1 ]]; then
            add_header "${f}"
            fixed=$((fixed + 1))
        else
            missing+=("${f}")
        fi
    fi
done

if [[ ${FIX} -eq 1 ]]; then
    echo "Updated ${fixed} file(s); re-checking all ${#FILES[@]} file(s)..."
    for f in "${FILES[@]}"; do
        if ! has_header "${f}"; then
            missing+=("${f}")
        fi
    done
fi

if [[ ${#missing[@]} -gt 0 ]]; then
    echo "Missing Copyright + SPDX-License-Identifier: ${SPDX_ID} header in ${#missing[@]} file(s):" >&2
    printf '  %s\n' "${missing[@]}" >&2
    echo "Run './scripts/check-license-headers.sh --fix' to add them." >&2
    exit 1
fi

echo "OK: all ${#FILES[@]} checked files carry Copyright + SPDX-License-Identifier: ${SPDX_ID}."
