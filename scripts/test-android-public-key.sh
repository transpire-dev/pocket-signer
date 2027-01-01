#!/usr/bin/env bash
# Copyright 2027 Pocket Signer contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
classes="$(mktemp -d)"
trap 'rm -rf "$classes"' EXIT
# Requires the Java compiler module. Also works on runtime images where
# the javac launcher isn't present but jdk.compiler is.
if command -v javac >/dev/null 2>&1; then
    compiler=(javac --release 17)
else
    compiler=(java com.sun.tools.javac.Main -source 17 -target 17)
fi
"${compiler[@]}" -d "$classes" \
    "$root/android/app/src/main/java/dev/transpire/pocketsigner/SshPublicKey.java" \
    "$root/android/tests/SshPublicKeyTest.java"
java -cp "$classes" dev.transpire.pocketsigner.SshPublicKeyTest
