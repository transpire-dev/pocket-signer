#!/usr/bin/env bash
# Copyright 2027 Pocket Signer contributors
# SPDX-License-Identifier: Apache-2.0
# Build the existing Go C bridge and small Android JNI adapter with NDK clang.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/android/app/build/generated/pocketsigner/jniLibs}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
ndk="${ANDROID_NDK_HOME:-${sdk:+$sdk/ndk/28.2.13676358}}"
if [[ -z "$ndk" || ! -d "$ndk/toolchains/llvm/prebuilt" ]]; then
    echo "Install NDK 28.2.13676358 and set ANDROID_HOME or ANDROID_NDK_HOME." >&2
    exit 1
fi
if ! go env GOVERSION >/dev/null 2>&1; then
    echo 'Go compiler not found. Use the version in go.mod (or newer).' >&2
    exit 1
fi
case "$(uname -s)" in
    Linux) host=linux-x86_64 ;;
    Darwin) host=darwin-x86_64 ;;
    *) echo 'Build the Android core on Linux or macOS.' >&2; exit 1 ;;
esac
toolchain="$ndk/toolchains/llvm/prebuilt/$host/bin"
[[ -d "$toolchain" ]] || { echo "NDK toolchain not found: $toolchain" >&2; exit 1; }
cd "$root"
tags="cbridge,ts_omit_ssh,ts_omit_dbus,ts_omit_c2n"

for abi in arm64-v8a x86_64; do
    case "$abi" in
        arm64-v8a) arch=arm64; target=aarch64-linux-android ;;
        x86_64) arch=amd64; target=x86_64-linux-android ;;
    esac
    cc="$toolchain/${target}35-clang"
    [[ -x "$cc" ]] || { echo "Missing NDK compiler: $cc" >&2; exit 1; }
    mkdir -p "$out/$abi"
    lib="$out/$abi/libpocketsigner.so"
    echo "Building $abi shared Go core"
    CGO_ENABLED=1 GOOS=android GOARCH="$arch" CC="$cc" \
        go build -trimpath -buildmode=c-shared -tags "$tags" \
        -ldflags '-linkmode=external -extldflags=-Wl,-z,max-page-size=16384,-soname,libpocketsigner.so' \
        -o "$lib" ./mobile/cbridge
    # Go emits a generated C header; it is not an APK resource.
    rm -f "$out/$abi/libpocketsigner.h"
    "$cc" -std=c11 -Wall -Wextra -Werror -fPIC -shared \
        -Wl,-z,max-page-size=16384,-z,relro,-z,now,--no-undefined,-soname,libpocketsigner_jni.so \
        -I "$root/mobile/cbridge/include" \
        "$root/android/app/src/main/cpp/bridge.c" -L "$out/$abi" -lpocketsigner \
        -o "$out/$abi/libpocketsigner_jni.so"
    # Android 15 supports 16 KiB page-size devices. Check every load segment.
    for so in "$out/$abi/"*.so; do
        alignments="$("$toolchain/llvm-readelf" -lW "$so" | awk '$1 == "LOAD" {print $NF}')"
        [[ -n "$alignments" ]] || { echo "No load segments in $so" >&2; exit 1; }
        for alignment in $alignments; do
            if (( alignment < 16384 )); then
                echo "16 KiB alignment check failed: $so ($alignment)" >&2; exit 1
            fi
        done
    done
    "$toolchain/llvm-nm" -D --defined-only "$out/$abi/libpocketsigner_jni.so" | grep 'Java_dev_transpire_pocketsigner_Core_nativeCall' >/dev/null
done
