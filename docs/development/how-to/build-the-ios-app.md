# How to build the iOS app

Build the SwiftUI iOS / iPadOS app (`PocketSignerApp`) and Swift 6 package (`PocketSignerKit`) backed by the static Go `PocketSignerCore.xcframework`.

## Architecture

- **`ios/Packages/PocketSignerKit`**: Pure Swift 6 package (testable on macOS with `swift test`) containing:
  - Wire-compatible Codable models (`Models.swift`) matching Go's JSON schemas (`internal/protocol`, `internal/inspect`, `internal/signer`, `mobile`).
  - Strict `pocketsigner://pair` and `pocketsigner://approve` URI parser (`PairingURI.swift`).
  - Keychain query builder & Swift-native signer (`KeychainVault.swift`) enforcing `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, `.biometryCurrentSet`, and never setting `kSecAttrSynchronizable`.
    - `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384` generate and sign natively in Swift using Apple Secure Enclave when available on hardware (iOS 26+ for `SecureEnclave.MLDSA87`), falling back cleanly to CryptoKit in device-only biometric Keychain on Simulator or older hardware, and recording the exact storage backend (`Secure Enclave` vs `Keychain (Device-Only)`).
    - `ecdsa-sha2-nistp521` generates and signs natively in Swift with `CryptoKit.P521` stored in device-only biometric Keychain.
    - `ssh-mldsa44-ed25519` (OpenSSH 10.6 compatibility) stores the raw envelope in device-only biometric Keychain and zeroes transient memory immediately after `ps_approve_with_key`.
  - `@MainActor @Observable` `AppState` (`AppState.swift`) and `PocketSignerCoreProtocol` (`CoreBridge.swift`).
- **`ios/PocketSignerApp`**: SwiftUI iOS app (`Approve`, `Keys`, `Macs`, `Settings`), live `XCFrameworkBridge.swift` calling the 17 C ABI functions in `pocketsigner.h`, AVFoundation QR code scanner (`QRScannerView.swift`), and graceful APNs handling.

## Prerequisites

- macOS with Xcode (iOS 17+ SDK; Xcode 26+/27+ SDK for `CryptoKit.MLDSA87` / `SecureEnclave.MLDSA87`)
- Go toolchain with CGo support
- [XcodeGen](https://github.com/yonaskolb/XcodeGen): `brew install xcodegen`

## 1. Build `PocketSignerCore.xcframework`

From the repository root:

```bash
./scripts/build-xcframework.sh
```

This runs `go build -buildmode=c-archive` over `./mobile/cbridge` with tags `cbridge,ts_omit_ssh,ts_omit_dbus,ts_omit_c2n` (no `gomobile` required) and outputs git-ignored `build/PocketSignerCore.xcframework` with both `ios-arm64` and `ios-arm64-simulator` slices.

## 2. Generate the Xcode project

```bash
cd ios
xcodegen generate
```

This generates git-ignored `ios/PocketSigner.xcodeproj`.

## 3. Configure signing for a physical iPhone (`ios/Local.xcconfig`)

`ios/project.yml` intentionally does not hardcode a `DEVELOPMENT_TEAM` or push entitlements. Instead, `ios/Config/Base.xcconfig` optionally includes git-ignored `ios/Local.xcconfig`.

Create `ios/Local.xcconfig`:

```xcconfig
DEVELOPMENT_TEAM = YOUR_APPLE_TEAM_ID
PRODUCT_BUNDLE_IDENTIFIER = com.yourdomain.pocketsigner
```

Then open `ios/PocketSigner.xcodeproj` in Xcode, select your iPhone, and build & run. *(Note: free Personal Team Apple IDs expire sideloaded provisioning profiles every 7 days and cannot use Push Notifications.)*

### Optional: enable direct APNs push notifications (paid Apple Developer Team)

Free Apple Developer accounts cannot use Push Notifications (pull-based refresh and [short-lived certificates](../../how-to/short-lived-certificates.md) work without APNs).

If you have a paid Apple Developer account and want direct `.p8` APNs wake-up alerts (see also [How to set up wake-up notifications](../../how-to/wake-up-notifications.md)):

1. Enable Push Notifications for your bundle ID in Apple Developer Portal and create an APNs `.p8` key.
2. Add the entitlements template to `ios/Local.xcconfig`:
   ```xcconfig
   CODE_SIGN_ENTITLEMENTS = PocketSignerApp/PocketSignerPush.entitlements
   ```
   (For TestFlight/Release archives, change `aps-environment` in a local copy from `development` to `production`.)
3. Run the app on your iPhone, allow notifications, and copy the APNs Device Token from the **Settings** tab (or let **Sync Keys** send it automatically).
4. Configure the `apns` block in `~/.config/pocket-signer/config.json` on your Mac and run:
   ```bash
   pocket-signer devices set-push <device-id> --mode apns --apns-token <hex-token>
   pocket-signer push test <device-id>
   ```

## 4. Run tests and Simulator builds

Run the Swift Package unit tests on macOS:

```bash
cd ios/Packages/PocketSignerKit
swift test
```

Build the iOS app for Simulator from the command line:

```bash
cd ios
xcodegen generate
xcodebuild \
  -project PocketSigner.xcodeproj \
  -scheme PocketSignerApp \
  -sdk iphonesimulator \
  -destination 'generic/platform=iOS Simulator' \
  CODE_SIGNING_ALLOWED=NO \
  build
```
