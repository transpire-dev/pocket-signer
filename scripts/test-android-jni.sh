#!/usr/bin/env bash
# Copyright 2027 Pocket Signer contributors
# SPDX-License-Identifier: Apache-2.0
# Runs the actual JNI adapter against a test-only fake Go ABI on Linux.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
classes="$(mktemp -d)"
trap 'rm -rf "$classes"' EXIT
if [[ -z "${JAVA_HOME:-}" ]]; then
    JAVA_HOME="$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")"
fi
headers="${JNI_INCLUDE_DIR:-$JAVA_HOME/include}"
platform="${JNI_PLATFORM_INCLUDE_DIR:-$headers/linux}"
[[ -f "$headers/jni.h" ]] || { echo "Install the JDK headers or set JNI_INCLUDE_DIR" >&2; exit 1; }
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fPIC -shared \
    -I "$headers" -I "$platform" -I "$root/mobile/cbridge/include" \
    "$root/android/tests/jni_mock.c" "$root/android/app/src/main/cpp/bridge.c" \
    -o "$classes/libpocket_mock.so"
if command -v javac >/dev/null 2>&1; then
    compiler=(javac --release 17)
else
    compiler=(java com.sun.tools.javac.Main -source 17 -target 17)
fi
"${compiler[@]}" -encoding UTF-8 -d "$classes" "$root/android/tests/JniMockTest.java"
java -cp "$classes" dev.transpire.pocketsigner.Core "$classes/libpocket_mock.so"
