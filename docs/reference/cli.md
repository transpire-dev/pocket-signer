# CLI and configuration

Reference for the `pocket-signer` host CLI, state files, `config.json`, and wake-up HTTP payloads.

## Global flags and environment

```text
pocket-signer [--config-dir DIR] [--version] <command> [args]
```

| Flag / Variable | Default | Description |
| :--- | :--- | :--- |
| `--config-dir DIR` | `~/.config/pocket-signer` | Directory holding `config.json`, `devices.json`, `server-key.json`, and Unix sockets. |
| `POCKET_SIGNER_CONFIG_DIR` | *(unset)* | Environment variable fallback for `--config-dir`. |
| `--version` | — | Print `pocket-signer <version>` and exit. |

## Commands

### `agent`

Run the SSH agent daemon and `tailcat` listeners.

```text
pocket-signer agent [--config-dir DIR] [--socket PATH] [--control-socket PATH] [--upstream-agent PATH] [--derp-map-url URL] [--host-name NAME]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--socket PATH` | `<config-dir>/agent.sock` | Override SSH agent Unix socket path (persisted to `config.json`). |
| `--control-socket PATH` | `<config-dir>/control.sock` | Override local control Unix socket path (persisted to `config.json`). |
| `--upstream-agent PATH` | *(original `SSH_AUTH_SOCK`)* | Proxy another SSH agent Unix socket (persisted to `config.json`). When unset, the daemon uses its original `SSH_AUTH_SOCK` unless it resolves to the Pocket Signer socket. |
| `--derp-map-url URL` | *(public Tailscale DERP)* | Optional custom DERP map URL for `tailcat` (persisted to `config.json`). |
| `--host-name NAME` | *(OS hostname)* | Display name advertised during pairing. |

### `pair`

Display a single-use pairing QR code and `pocketsigner://pair?...` URI and wait for an iPhone or iPad to pair.

```text
pocket-signer pair [--name LABEL] [--timeout 2m] [--config-dir DIR] [--control-socket PATH]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--name LABEL` | *(agent host name)* | Host display label shown in the iOS app. |
| `--timeout DURATION` | `2m` | Pairing window duration. |

### `cert mint`

Mint an ephemeral OpenSSH user certificate signed by a CA key on your paired phone. Requires `--out PATH` and/or `--load-agent`.

```text
pocket-signer cert mint [flags]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--ca FINGERPRINT` | *(only key if single)* | CA key `SHA256:...` fingerprint (required when the agent holds multiple keys). |
| `--type ALGO` | `p384` | Ephemeral subject key type: `p384`, `p521`, `mldsa44-ed25519`, `mldsa87-p384`, or `ed25519`. |
| `--principals LIST` | *(required)* | Comma-separated valid SSH principals (remote usernames). |
| `--key-id ID` | `pocket-signer` | Certificate Key ID string. |
| `--valid-for DURATION` | `12h` | Certificate lifetime. |
| `--out PATH` | *(none — RAM only)* | Optional output private key path (`0600`); writes signed cert to `PATH-cert.pub` (`0644`). |
| `--load-agent` | `false` | Ask the running agent to reuse a valid matching ephemeral certificate or provision a new one over `tailcat`, and serve it from RAM until expiry. |
| `--socket PATH` | *(from `config.json`)* | Override SSH agent Unix socket path. |
| `--control-socket PATH` | *(from `config.json`)* | Override control Unix socket path. |

### `devices`

Manage paired iOS/iPadOS devices.

```text
pocket-signer devices list [--config-dir DIR] [--control-socket PATH]
pocket-signer devices revoke <device-id> [--config-dir DIR] [--control-socket PATH]
pocket-signer devices set-push <device-id> --mode none|ntfy|apns|webhook [flags]
```

`devices set-push` flags:

| Flag | Mode | Description |
| :--- | :--- | :--- |
| `--mode` | all | Required: `none`, `ntfy`, `apns`, or `webhook`. |
| `--ntfy-url URL` | `ntfy` | Required `ntfy` topic endpoint URL. |
| `--ntfy-token TOKEN` | `ntfy` | Optional Bearer token sent in `Authorization` header. |
| `--webhook-url URL` | `webhook` | Required HTTPS webhook endpoint URL. |
| `--webhook-token TOKEN` | `webhook` | Optional Bearer token sent in `Authorization` header. |
| `--apns-token HEX` | `apns` | Required APNs device token hex string. |

### `keys`, `status`, `push test`, `version`

- `pocket-signer keys` — list cached phone public keys (with `authorized_keys` lines) and loaded ephemeral certificates with UTC expiration timestamps.
- `pocket-signer status` — print daemon state, socket paths, optional upstream agent path, redacted `tailcat` listener address, active device count, cached key count, pending requests, and loaded ephemeral cert count.
- `pocket-signer push test <device-id>` — send a test wake-up notification with a `test-<hex>` request ID.
- `pocket-signer version` — print the build version and exit.

## State directory and `config.json`

Pocket Signer strictly validates permissions on open: the config directory must be `0700`, and `config.json` and `devices.json` must be `0600`.

| File | Purpose |
| :--- | :--- |
| `config.json` | Host daemon settings and optional direct APNs credentials. |
| `devices.json` | Paired device node public keys, cached SSH public keys, push settings, and revocation timestamps. |
| `server-key.json` | Persistent `tailcat` WireGuard server identity for the host. |
| `agent.sock` | SSH agent Unix socket (`SSH_AUTH_SOCK` / `IdentityAgent`). |
| `control.sock` | Local control Unix socket used by CLI subcommands. |

### `config.json` schema

```json
{
  "mode": "daily_cert",
  "sign_timeout_seconds": 90,
  "socket_path": "/Users/alice/.config/pocket-signer/agent.sock",
  "control_socket_path": "/Users/alice/.config/pocket-signer/control.sock",
  "upstream_agent_path": "",
  "derp_map_url": "",
  "apns": {
    "team_id": "",
    "key_id": "",
    "key_path": "",
    "bundle_id": "",
    "sandbox": false
  }
}
```

- `sign_timeout_seconds`: how long a pending signing request waits for phone approval before expiring (default `90`). Restart `pocket-signer agent` after editing `config.json`.
- `upstream_agent_path`: optional Unix socket path of another SSH agent to proxy. Pocket Signer merges upstream public keys into listings, signs with upstream keys it does not own, and forwards agent mutations and extensions to upstream. Can also be set via `pocket-signer agent --upstream-agent PATH`; when empty, the original `SSH_AUTH_SOCK` is used if it does not resolve to Pocket Signer's own socket.
- `derp_map_url`: optional URL for a private Tailscale DERP map. Can also be set via `pocket-signer agent --derp-map-url URL`.

## Wake-up HTTP formats

### `ntfy` request

- **Method:** `POST <ntfy_url>`
- **Headers:**
  - `Title`: wake-up title
  - `Click`: `pocketsigner://approve?req=<request_id>`
  - `Tags`: `key`
  - `Authorization`: `Bearer <ntfy_token>` *(when `--ntfy-token` is set)*
- **Response:** expects HTTP `2xx`.

### Webhook payload

- **Method:** `POST <webhook_url>`
- **Headers:**
  - `Content-Type: application/json`
  - `Authorization: Bearer <webhook_token>` *(when `--webhook-token` is set)*
- **Body:**

```json
{
  "event": "sign_request",
  "request_id": "<request_id>"
}
```

- **Response:** expects HTTP `2xx`.
