# Developing Pocket Signer

These pages are for people and agents changing Pocket Signer: its Go host agent, C bridge, SwiftUI iOS app, inspection extensions, documentation, and releases. To install and use Pocket Signer, start on the [Using Pocket Signer](../index.md) tab instead.

## How-to guides

- [How to build the iOS app](how-to/build-the-ios-app.md) — compile `PocketSignerCore.xcframework`, generate the Xcode project, configure `Local.xcconfig` and direct APNs `.p8`, and run Swift/Simulator tests.
- [How to run the headless simulator](how-to/run-the-simulator.md) — exercise pairing, inspection, signing, and certificate flows locally with `pocket-signer-sim`.
- [How to cut a release](how-to/cut-a-release.md) — sign and Apple-notarize macOS/Linux releases on Linux with `rcodesign` and update the Homebrew tap.

## Reference

- [Inspection extensions](reference/inspection-extensions.md) — compiled-in payload and certificate validator contract (including `allmyram`).
- [Writing the docs](reference/writing-the-docs.md) — two-reader split, Diátaxis forms, and house rules.

## Explanation

Two explanation pages serve both users and contributors:

- [How Pocket Signer works](../explanation/how-pocket-signer-works.md) — architecture, `tailcat`, daily certificates, and YubiKey trade-offs.
- [Security model](../explanation/security-model.md) — Secure Enclave vs. Keychain, phone-verified payloads, and DERP metadata transparency.
