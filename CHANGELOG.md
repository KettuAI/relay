# Changelog

All notable changes to kettu-relay. Versions follow [semantic versioning](https://semver.org).

## [Unreleased]

## [0.1.12] - 2026-12-30

- Retires replaced and revoked webhook host sessions synchronously before starting the WebSocket
  close handshake, so peers receive the `4409` or `4401` close code instead of an abrupt EOF while
  closing sockets can no longer accept deliveries, send replies, or overwrite routes. Shutdown now
  also interrupts in-flight upgrade and close handshakes (#76, #80, thanks @qq01-hub, @arixbit).
- Rejects `KETTU_RELAY_JOIN_TIMEOUT` and `KETTU_RELAY_WEBHOOK_GRACE` values that overflow
  `time.Duration` instead of silently falling back to defaults, and caps numeric count settings at
  `2147483647` (#74, #78, thanks @qq01-hub, @arixbit).

## [0.1.11] - 2026-12-29

- Recovers from a damaged sync index: `POST /v1/sync/reset` keeps the damaged `index.json` aside and
  starts a clean vault under a generation no device has seen, so devices that synced before are told
  instead of missing new items. Index and blob writes now survive a crash (#71, #84, #88, #93,
  thanks @qq01-hub).
- Keeps a sync item readable while another device saves it. The read could return `404`, and the
  client then skipped that update (#79, #93, thanks @qq01-hub).
- Starts with a damaged `webhooks.json`: the file is kept aside and the routes are rebuilt as hosts
  reconnect. A route that cannot be saved is rolled back instead of acknowledged (#73, #84, thanks
  @qq01-hub).
- Delivers a webhook that was queued during a host's reconnect only after the host's welcome, so it
  is no longer lost with a `503` (#87, #89).
- Counts only devices that have not asked to join yet against `MaxPendingDevices`, so a low value no
  longer lowers the per-host device cap (#70, #84, thanks @qq01-hub).
- Lets only one `kettu-relay web update` run at a time: an updater that lost its lock stops before it
  changes the served version (#72, #84, thanks @qq01-hub).

## [0.1.10] - 2026-12-25

- Counts waiting devices alongside joined devices when enforcing `MaxDevicesPerHost` and re-checks
  the joined count on token accept, releasing waiting slots on disconnect, timeout, revocation, or
  host replacement while leaving host reconnects at cap unaffected (#62, #66, thanks @qq01-hub).
- Separates the webhook host reconnect grace window (`KETTU_RELAY_WEBHOOK_GRACE`) from the
  per-delivery ack timeout, aborts promptly on caller cancellation in both phases, and caps
  concurrent reconnect waiters per host and globally (#63, #66, thanks @qq01-hub).
- Rejects non-UTF-8 item IDs in the zero-knowledge E2EE sync store (`/v1/sync/*`) with
  `400 invalid_request` and documents the UTF-8 requirement in `PROTOCOL.md`, while preserving
  loading of existing legacy indexes (#64, #67, thanks @qq01-hub).
- Runs relay drain concurrently with HTTP and ACME server shutdown using independent deadlines
  bounded within standard container stop timeouts, drains offline webhook reconnect waiters
  immediately (`503 offline`) while keeping active webhook sessions open until HTTP shutdown
  completes, and logs HTTP shutdown errors (#65, #67, thanks @qq01-hub).

## [0.1.9] - 2026-12-23

- Serves `/_kettu/frame-plugin`, the address a plugin's own page is shown at, with
  `Connection-Allowlist: ()`, so the browser refuses the page every connection and host name
  lookup. The web client of Kettu 0.1.98 and later shows such pages only behind this header, and the
  plugin's plain view otherwise (#58).

## [0.1.8] - 2026-12-13

- Accepts Unicode item IDs in the zero-knowledge E2EE sync store (`/v1/sync/*`) so non-ASCII
  collection and entity identifiers round-trip reliably (#42).
- Updates `golang.org/x/crypto` to `v0.61.0` (#31) and `github.com/coder/websocket` to `v1.8.16` (#32).

## [0.1.7] - 2026-12-13

- Exposes per-relay `WriteTimeouts` and `QueueDrops` counters in `relay.Stats` so deployments and
  monitoring tools can observe congested WebSocket clients and backpressure drops (#46).
- Bumps the Go toolchain to `1.27.5` and updates `golang.org/x/net` (`v0.64.0`) and
  `golang.org/x/crypto` (`v0.60.0`) for standard library and IDNA security fixes.
- Documents nullable `maxDevices` for unlimited device quota in `PROTOCOL.md` and adds community
  links to `README.md` / `README.zh-CN.md` (#44).

## [0.1.6] - 2026-12-09

- Adds a self-hosted Bot webhook gateway (`/v1/host` host tunnel registration and `/hooks/:entryId`
  public ingress, announced as feature `webhooks`) wire-compatible with Kettu's official connectors
  gateway, allowing self-hosted `kettu-relay` deployments to receive Feishu, Slack, Discord, WeCom,
  Telegram, DingTalk, and generic webhooks directly without Kettu Cloud (#37).
- Adds a zero-knowledge end-to-end encrypted configuration sync store (`/v1/sync/*`, announced as
  feature `sync`) supporting all 13 E2EE sync domains, conditional `If-Match` / `If-None-Match` ETag
  CAS updates, `vaultGeneration` resets, and 90-day tombstones so self-hosted and offline/Local Mode
  Kettu devices can sync workspaces through their own relay (#38).

## [0.1.5] - 2026-12-08

- Adds self-hosted `/v1/hosts` account-free host discovery and optional custom token authentication
  (including static tokens, JWKS/JWT verification, and external auth webhooks) so teams and
  self-hosted deployments can discover and pair machines without a Kettu account (#29).
- Raises the per-host concurrent device slot cap from 8 to 32 to support multi-device connections
  alongside dedicated Data Lane channels for port tunnels, file inbox transfers, and live sync
  push (#34).

## [0.1.4] - 2026-12-07

- Serves `Service-Worker-Allowed: /` on `/assets/media-worker-*` so the web client's media service
  worker registers at root scope for ranged streaming playback and large file downloads.
- Allows HTTPS redirects to Kettu's CNB mirror hosts (`cnb.cool` and `asset.cnb.cool`) when
  updating the web client through `download.kettu.sh`, with the same SHA-256 verification.

## [0.1.3] - 2026-11-28

- `kettu-relay web update` checks for a newer Kettu web client immediately and hot-reloads it
  without restarting a running relay or dropping active connections, or updates the copy on disk
  when the relay is stopped.

## [0.1.2] - 2026-11-25

- `install.sh` downloads from Kettu's download service and falls back to GitHub, so a server that
  cannot reach GitHub can install and update the relay; it is served at
  `https://kettu.sh/relay/install`. It takes the service unit from the archive, which now carries
  it under `deploy/`, instead of from raw.githubusercontent.com.
- When GitHub cannot be reached, the web client is downloaded from Kettu's download service,
  checked against the same release's SHA-256 checksums.

## [0.1.1] - 2026-11-25

- Serves the web client's artifact frames, `/_kettu/frame`, `/_kettu/frame-strict` and
  `/_kettu/frame-viewer`, with an isolated sandbox CSP and Permissions-Policy, and its viewer files
  under `/_kettu/viewer/` with read-only CORS headers, so artifacts open live in the web client
  the relay serves (Kettu 0.1.21 or later).
- The `relay` package gives programs built on it more to work with: `Hosts` lists the signed-in
  hosts with their last profile, `Stats` counts hosts, devices, pairs and bytes, `Undrain` ends a
  drain, `CloseAll` closes every socket without stopping, and an Admission that implements
  `DeviceGrants` gives each device a grant of its own, which `Revoke` matches.
- `install.sh` installs the latest release on Linux and macOS after checking it against
  `SHA256SUMS`, and on Linux with systemd sets up the `kettu-relay` service and prints the link.

## [0.1.0] - 2026-11-24

The first version.

- Serves Kettu relay protocol 1 with the `access-key` and `drain` features: computers sign in with
  the relay's access key, devices bring no token.
- Makes its access key on first start, or takes `KETTU_RELAY_ACCESS_KEY`; `kettu-relay key reset`
  makes a new one and cuts off the computers signed in with the old one.
- Certificates three ways: Let's Encrypt for a domain, your own proxy in front, or a self-signed
  certificate pinned by clients at an IP address. Plain http only on a loopback address.
- Prints a link with the address and the key, and the pin at an IP address, for Kettu's settings,
  on the first start; later starts log it with the key masked, and `kettu-relay link` prints it in
  full.
- Bounds what devices without a key can hold: caps on the relay's connections and each address's,
  a queue of waiting devices per computer, and a deadline for a device the computer never answers,
  all of them settings.
- Behind a proxy, listens on loopback unless told otherwise and takes connections only from the
  trusted proxies. Refuses to start with a key file or private key others can read.
- Serves the Kettu web client from the latest Kettu release, checked against its SHA-256, with the
  `web` feature.
- Archives for Linux, macOS and Windows, each on amd64 and arm64, with the license and
  third-party notices, and the image `ghcr.io/kettuai/relay` for Linux on amd64 and arm64.
