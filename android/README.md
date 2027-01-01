# Pocket Signer for Android 15 — certificate MVP

The Android app reuses the upstream Linux agent, Go protocol, tailcat transport,
payload inspection and certificate minting code. It uses the existing
`mobile/cbridge` ABI via a small JNI adapter; there are no Kotlin/Compose or
gomobile dependencies. The Android UI is Java 17 with platform widgets.

## Supported workflow

* Android 15 / API 35; arm64-v8a (normal phones) and x86_64 (development).
* One Android Keystore-generated non-exportable NIST P-384 SSH **CA** key,
  hardware-backed by TEE (or StrongBox if the provider actually supports it).
* Strong biometric authentication for **each** native signing operation.
* Pair with the existing Linux agent using a manually pasted pairing URI.
  Pull requests while the app is open. No background service or push required.
* Review, approve or reject an SSH user certificate on the phone.
* Several paired Linux hosts; explicit public-key sync; CA deletion and unpairing.
* The Linux agent handles the resulting short-lived certificate locally.

Not supported yet: arbitrary SSH authentication or SSHSIG signing with the CA
key (intentionally blocked), camera QR scanning, push/background polling,
additional CA keys, importing/exporting keys, post-quantum signing,
Android 14 or older, or software-only / weak-biometric devices.

## Build from source

Requirements:

* JDK 17; Gradle 8.9; Android Gradle Plugin 8.7.3 (declared in project).
* Android SDK platform **35**, build-tools 35.0.0 and NDK **28.2.13676358**.
* Upstream Go toolchain declared in the repository's `go.mod` (1.27.5 at
  the base revision) and access to the existing Go module dependencies.
* Linux x86_64 or macOS with the corresponding NDK host toolchain.
* A real Android 15 phone with an enrolled class-3 / strong biometric and
  hardware-backed P-384 with secure hardware-enforced authentication.
  Emulators may compile/install the APK but normally cannot satisfy the key policy.

In the upstream repository root:

```bash
export ANDROID_HOME="$HOME/Android/Sdk"   # change to your installed SDK
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"

sdkmanager "platforms;android-35" "build-tools;35.0.0" "ndk;28.2.13676358"
# Accept any required SDK license prompts.
go test ./mobile -run '^TestAndroidCertificate'
./scripts/test-android-public-key.sh
./scripts/test-android-pairing-input.sh
go test ./mobile -run '^TestAndroidNetworkSnapshot'
# Linux only, with the JDK JNI headers installed:
./scripts/test-android-jni.sh

gradle -p android --no-daemon :app:assembleDebug
adb install android/app/build/outputs/apk/debug/app-debug.apk
```

Gradle runs `scripts/build-android-core.sh` automatically. It builds the same Go
C bridge as the iOS app, as a shared library, then links the JNI adapter. Every
native ELF load segment is checked for 16 KiB alignment (Android 15 can use
16 KiB pages); CI also checks APK ZIP alignment. You can override the NDK
location with `ANDROID_NDK_HOME` if needed.

Use Android Studio by opening the `android/` directory, selecting local Gradle
8.9 and JDK 17, and setting the SDK environment before building. The source
distribution intentionally does not include a Gradle wrapper JAR.

A debug APK is **only for testing**. For real deployment, build and sign a
non-debuggable release APK with a controlled release signing key:
`gradle -p android :app:assembleRelease`, then use your usual
`zipalign` / `apksigner` release-signing procedure. Keep that signing key safe
(and use the same release certificate for updates). Do not install an APK from
an untrusted build/signing source.

## Pair and mint a certificate

Build the unmodified host CLI:

```bash
go build -o ./bin/pocket-signer ./cmd/pocket-signer
./bin/pocket-signer agent
```

On the phone, install the app, tap **Create CA key**, enter the exact
certificate principal (e.g. your remote Linux username or Forgejo username),
and confirm. The app reports the actual Keystore security level or refuses key
generation; there is no software fallback.

In another Linux terminal:

```bash
./bin/pocket-signer pair --name "Linux workstation"
```

Copy the one-time pairing URI printed beneath the QR code to your phone using a
trusted local channel. In the app, tap **Pair computer**, paste the URI, and
pair. Only pair a computer you recognize. Don't publish the URI or send it
through untrusted services. Clear it from the clipboard when done. The Android app deliberately has
no camera scanner or camera permission.

If pairing fails, start a fresh session (the default expires after two minutes)
and check the fixed, secret-free diagnostics in debug builds:

```bash
./bin/pocket-signer pair --name "Linux workstation" --timeout 5m
adb logcat -s PocketSigner:W
```

Android 11+ restricts native Go's network-interface enumeration for ordinary
apps. Instead, the Android bridge reads the active network's LinkProperties via
ConnectivityManager (normal ACCESS_NETWORK_STATE permission), and supplies
that interface and its IP prefixes to Tailscale's RegisterInterfaceGetter hook.
The snapshot is refreshed before each foreground network RPC (pair, sync,
poll, approve and reject). This avoids the initial netmon permission failure
without requesting VPN privileges or changing device routing. No VPN is
started or bypassed. A connectivity change during a short-lived RPC may
require retrying it. Local key management remains available offline.

For network errors, the debug log distinguishes denied operations during
netmon.New, createEngine and newNetstack from connection failures. If the
problem persists, capture system-level denials as well:

```bash
adb logcat -v threadtime | grep -Ei 'PocketSigner|avc:.*denied|AndroidRuntime'
```

Do not share the pairing URI, token or full tailcat address.

Check the key:

```bash
export SSH_AUTH_SOCK="$HOME/.config/pocket-signer/agent.sock"
ssh-add -l
ssh-add -L
```

Compare the displayed CA fingerprint with the one on the phone.

### Configure each target SSH account once

On the phone, tap **Copy authorized_keys entry**. Append that exact line to
the intended account's existing `~/.ssh/authorized_keys` on your server.
It looks like this (the blob below is a placeholder):

```text
restrict,pty,cert-authority,principals="alice" ecdsa-sha2-nistp384 AAAA...
```

Keep your existing working access and a separately enrolled backup key. The
copied entry restricts forwarding and user-rc while permitting a PTY; adjust
server-side permissions explicitly if your workflow requires forwarding. A
plain public key entry without `cert-authority` is not sufficient for certificate
authentication.

Only trust this CA for the account(s) it should access. Do not install a
personal CA as a shared server-wide or multi-user Forgejo CA. With a central CA,
enforce independent principal issuance/authorization policy on the server.

### Daily use

Run the following on Linux with the correct principal and fingerprint copied
from the Android app:

```bash
./bin/pocket-signer cert mint \
    --ca 'SHA256:REPLACE_WITH_CA_FINGERPRINT' \
    --principals alice \
    --type ed25519 \
    --valid-for 12h \
    --load-agent
```

While the command is waiting, open Android Pocket Signer and tap **Check
certificate requests** for that computer. Tap **Review certificate**. Verify
the principal, CA and subject fingerprints, validity and extensions. **Use
biometrics** prompts with the Android system biometric UI. On approval, the
phone signs exactly the reviewed bytes and sends a DER ECDSA signature; Go
validates and converts the signature before forwarding it to the agent.

The default upstream agent signing timeout is 90 seconds; start minting and
poll promptly with both devices online. Retry if the request times out.

`--load-agent` alone (without `--out`) keeps the day private key and
certificate in the running Linux agent; the CA private key is not exported.
You may select `--type p384` instead of `ed25519` for the temporary subject if
desired.

```bash
ssh-add -L   # should include an *-cert-v01@openssh.com key
ssh -o IdentityAgent="$HOME/.config/pocket-signer/agent.sock" alice@server
```

The phone is not needed for subsequent SSH logins during the certificate's
validity. Start the agent and mint another certificate if its RAM contents
are lost or the certificate expires. Do not register this CA as a normal SSH
login key on GitHub (ordinary per-request SSH auth is outside this MVP).

## Security policy

The phone-side Go bridge refuses:

* Non-certificate input, malformed or trailing input, SSH host certificates,
  another CA key or a certificate for the CA itself.
* Anything other than exactly the locally configured principal. The principal
  is immutable for that key. The Android UI admits 1–128 ASCII letters/digits,
  dots, underscores, @ and hyphens; certificate IDs must be printable ASCII.
* Expired/future/backdated certificates outside a small clock-skew window,
  certificates exceeding 12 hours plus the upstream five-minute backdating,
  unsupported key algorithms, critical options and unknown extensions.
* Expired requests, metadata mismatches, changed payload hashes, invalid
  signatures and replays after the decision has been accepted.

The CA uses Android Keystore `SHA384withECDSA` with auth-per-use strong
biometrics (`BiometricPrompt.CryptoObject`). It is configured to be invalidated by new biometric enrollment or removal
of all enrolled biometrics; the app checks actual key origin, size, purpose, security
level, auth parameters and SSH public blob. No PIN-only/software fallback.
No private SSH bytes ever enter the app or Go. The Go transport pairing key is
distinct from the signing CA and stored in app-private, no-backup state.
The app excludes app state and preferences from cloud backup/device transfer,
prevents screenshots and hides overlay windows.

CA/host metadata and pairing are managed by the upstream Go engine. Requests
are inspected independently in Go and approved bytes are hash-bound to the
review. The phone treats the paired host name as a label, not a trusted SSH
destination. The default upstream tailcat relay infrastructure may observe
timing and IP metadata, not the encrypted signing payload. This MVP uses the
upstream default DERP map; no account or push provider is required.

A stolen or compromised laptop can use a valid temporary key until expiration;
existing sessions may outlive certificate validity. A fully compromised phone
or malicious app update remains a significant risk. Neither this implementation
nor the upstream project has been independently audited here.

## Android 15 acceptance checklist (real device required)

1. Build debug APK in CI, install on an API 35 arm64-v8a device, start the app.
   App must load both .so files, and respect system bars/navigation insets.
2. Enroll a strong biometric, create a CA, confirm TEE/StrongBox display.
   Check the identical SHA-256 fingerprint on the host. Repeat on a
   software-only emulator: creation must fail, not create a software key.
3. Restart app/phone and confirm the same key and pairing persist.
4. Pair from Linux by pasting the URI, including on Wi-Fi and cellular.
   Retry after switching networks. Confirm the application requests no
   camera permission and the debug log does not disclose pairing secrets.
   Mint with `--load-agent` as above, verify that review
   shows the exact principal, times, subject and CA. Approve with biometric;
   mint succeeds. Use the certificate to log in to a real OpenSSH server.
5. Turn off the phone or disconnect it; a **new** SSH connection with the
   already loaded day certificate must succeed without another approval.
6. Mint with `--valid-for 2m`; after expiry, a new connection using only the
   agent day key must fail (disable SSH connection multiplexing and other auth
   methods for this test). Existing sessions are not revoked by expiry.
7. Reject a request, cancel biometric, background the app during biometric,
   and let another request expire. None should issue a valid certificate.
8. Try a different principal, multiple principals, `--valid-for 24h`, host
   certificates, and raw SSH login signed directly by this CA: all are blocked.
9. Enroll a new biometric, remove all biometrics or clear the screen lock. The old CA should
   fail closed. Delete it and create/re-enroll a new key only after confirming
   backup access. Unpair and revoke the phone on the Linux agent:
   `pocket-signer devices list`, `pocket-signer devices revoke DEVICE_ID`.
10. Validate on a 16 KiB-page Android 15 device if your fleet includes one.
    Check `adb shell getconf PAGE_SIZE` and the CI alignment checks.

## Test status

Host-language tests do not establish device security. The Go tests exercise
certificate policy and an end-to-end Go agent/mint/signature round trip using
a software test key in place of the hardware Keystore. The Java public-key test
checks SEC1 and OpenSSH fingerprint compatibility; the JNI test exercises
the adapter on Linux with a mock Go ABI. See [VALIDATION.md](VALIDATION.md)
for the authoring-time checks.

The supplied patch includes CI for the SDK/NDK build, lint, Go tests and APK
alignment; no actual Android device or SDK/NDK was available during authoring.
The first trusted deployment should be contingent on a successful build, this
device checklist and a security review.
