# How to set up wake-up notifications

iOS suspends background apps aggressively. Wake-up notifications are strictly optional and carry only an opaque `request_id` deep link (`pocketsigner://approve?req=<id>`) — never challenges, hostnames, keys, or signatures.

!!! note "TestFlight note"
    Pocket Signer currently runs no hosted push relay server. Public TestFlight users should use `--mode none` (paired with [short-lived certificates](short-lived-certificates.md)), `--mode ntfy`, or `--mode webhook`. Direct APNs `.p8` requires self-building the iOS app under your own paid Apple Developer account (see the **Developing Pocket Signer** tab).

## 1. Find your `<device-id>`

List your paired devices to get the `<device-id>` for the commands below:

```bash
pocket-signer devices list
```

## 2. Choose a wake-up mode

### No push (default)

Open Pocket Signer on your iPhone and pull to refresh when a signing request is waiting, or mint a [12-hour daily certificate](short-lived-certificates.md) once each morning so SSH needs no wake-ups all day:

```bash
pocket-signer devices set-push <device-id> --mode none
```

### `ntfy` (public `ntfy.sh` or self-hosted)

Pocket Signer posts a notification with a `Click: pocketsigner://approve?req=<id>` deep link to an `ntfy` topic.

1. Install the separate **`ntfy` iOS app** on your iPhone and subscribe to an unguessable topic name (or a topic on your own self-hosted `ntfy` server).
2. Configure the device on your host (`--ntfy-token` is optional for unauthenticated public topics):

```bash
pocket-signer devices set-push <device-id> --mode ntfy \
  --ntfy-url https://ntfy.example.com/my-unguessable-topic \
  --ntfy-token "$NTFY_TOKEN"
```

When a signing request arrives, tap the `ntfy` alert to jump directly to Pocket Signer's approval screen.

### Generic HTTPS webhook

Send a JSON `POST` wake-up event to your own endpoint (`--webhook-token` is optional):

```bash
pocket-signer devices set-push <device-id> --mode webhook \
  --webhook-url https://hooks.example.com/wake \
  --webhook-token "$WEBHOOK_TOKEN"
```

See [CLI and configuration](../reference/cli.md#webhook-payload) for the exact HTTP headers and JSON payload.

### Direct APNs (self-built iOS app only)

Direct APNs uses your own Apple Developer `.p8` key and requires self-building the iOS app with push entitlements (see **Developing Pocket Signer → How to build the iOS app**).

1. Add the `"apns"` block to `~/.config/pocket-signer/config.json` (use `"sandbox": true` for Xcode debug builds, `"sandbox": false` for TestFlight or Release archives):

```json
{
  "apns": {
    "team_id": "YOUR_TEAM_ID",
    "key_id": "YOUR_KEY_ID",
    "key_path": "/path/to/AuthKey_XXXXXXXXXX.p8",
    "bundle_id": "com.yourdomain.pocketsigner",
    "sandbox": true
  }
}
```

2. Assign the APNs device token shown in Pocket Signer's **Settings** tab:

```bash
pocket-signer devices set-push <device-id> --mode apns \
  --apns-token <device-token-hex>
```

## 3. Test wake-up delivery

Send a test wake-up ping to verify your configuration:

```bash
pocket-signer push test <device-id>
```
