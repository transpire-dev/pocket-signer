# Implementation validation

Base upstream commit: `360c6535a3a1b90ba25435b0a56adf3bcaf31566`
(tree `91858434e18610521a8cbd865aacfc328c9c7447`). All upstream source files
were retrieved at that commit and their Git blob hashes checked. The local
baseline tree matched the upstream tree exactly.

Scope: source-level Android 15/API 35 port, not a released or audited APK.

| Check | Result |
| --- | --- |
| Java public-key wire/SEC1 encoding, 32 random P-384 keys checked with installed OpenSSH, wrong curve, SHA-256 | Passed |
| JNI adapter compiled with GCC C11, strict warnings, OpenJDK JNI headers | Passed |
| Real JVM JNI adapter calls against test stub Go ABI, Unicode/error/NUL handling | Passed |
| Java 17 grammar parse of application files using JDK compiler | Passed (syntax only; Android types not resolved) |
| Manifest and data extraction XML parsing | Passed |
| CI workflow YAML parsing | Passed |
| Build/test shell syntax | Passed |
| Upstream license header check and Git diff whitespace check | Passed |
| Go certificate policy tests and agent/mint E2E | Added; not executed |
| Native Go/NDK build, Gradle build, Android lint, ELF and APK 16 KiB alignment | CI defined; not executed |
| Android 15 hardware Keystore, biometrics, tailcat connection, OpenSSH login using actual phone-issued cert | Not executed; required on real device |

The workspace has a Java runtime with the JDK compiler module, GCC and OpenSSH.
It has no Go compiler, Android SDK/NDK, Gradle or connected Android device.
The mock JNI test used OpenJDK 21 JNI headers (not Android's NDK headers).
The Java wire test and JNI test used the Java compiler module with language
and target level 17 since the runtime image lacks the full JDK release symbols.

The Android APIs were cross-checked against Android 15 AOSP and developer
documentation. Hardware behavior cannot be established from those checks.
See the Android README for the required device acceptance checklist.
