# Kettu relay protocol 1

This is the protocol between Kettu clients and a Kettu relay, as kettu-relay serves it. Every relay
of protocol 1 speaks the same messages; relays differ only in who they let sign in and in the
features they add. The test vectors are in [`relay/testdata`](relay/testdata).

A **host** is a Kettu computer: the desktop app or the daemon. A **device** is anything that
connects to a host: the iPhone app, a browser, another computer. The relay joins a device's socket
to a socket the host opens for it and then passes binary messages between them unchanged. They are
the Noise messages of Kettu's encrypted channel; the relay cannot read them.

## For client developers

The facts a client of a self-hosted relay relies on:

- **Discovery.** `GET /v1` answers `{"relay":"kettu","protocol":1,"regions":[],"features":[...],"version":"0.2.0"}`.
  In default access-key mode a self-hosted relay lists `access-key`, `hosts` (unless `KETTU_RELAY_DISCOVERY=off`),
  and `drain`, plus `web` while it serves the web client. In account token mode (`KETTU_RELAY_TOKEN_KEYS` or
  `KETTU_RELAY_VERIFY_URL`), it lists `hosts` (unless disabled), `relay-tokens` (when public keys are configured),
  and `drain` (plus `web` if enabled), without `access-key`. `regions` is always an empty array on a standalone
  relay. `version` is the program's version and may be missing on other relays.
- **Host sign-in.** In access-key mode, the host puts the relay's access key in the sign-in message's
  existing `token` field: `{"type":"sign-in","publicKey":"...","signature":"...","token":"krk_..."}`.
  The relay compares it in constant time; a wrong key closes the socket with 4401. In account token mode,
  the host sends an account access token or a signed `kr1.` relay token in `token`.
- **Devices.** In access-key mode, a device sends `{"type":"connect","features":["drain"]}` with **no `token` field**.
  The relay also takes an empty or any other token and ignores it. A device must never send a Kettu
  account token to a relay it does not trust for one. In account token mode, the device must include a
  valid token belonging to the same account as the target host; otherwise the relay closes with 4403.
- **Host listing (`GET /v1/hosts`).** When the relay lists `hosts`, signed-in discoverable hosts send a
  `profile` message on their control socket and authorized clients query `GET /v1/hosts` with
  `Authorization: Bearer <credential>` (the relay's `krk_...` access key in access-key mode, or an account /
  `kr1.` relay token in account token mode). Access-key discovery requires no Kettu account and enforces no
  device-count quota.
- **The link.** `kettu-relay link` prints `<origin>#key=<access key>`, plus `&pin=<pin>` for a relay at
  an IP address: `https://relay.example.com#key=krk_...` or
  `https://203.0.113.7#key=krk_...&pin=...`. The origin is `https://host[:port]` with no path; it
  is `http://` only on a loopback address. The key is `krk_` followed by 43 characters of base64url
  (32 bytes). Unknown fields after `#` are ignored. The relay prints the full link on its first
  start and on `kettu-relay link` only; its log shows the key masked as `krk_…` and its last four
  characters, which is not a link a client takes.
- **The pin.** A relay at an IP address has a self-signed certificate. Its pin is the SHA-256 of the
  certificate's SubjectPublicKeyInfo in DER, in base64url without padding (43 characters), the same
  pin clients already use for relays reached by IP. A client checks the pin alone, not the
  certificate's issuer, name or dates.
- **The signed origin** is the origin in the link, exactly as printed.

## Discovery

`GET /v1` returns JSON, readable from any origin (`Access-Control-Allow-Origin: *`):

| Field | Meaning |
| --- | --- |
| `relay` | Always `"kettu"`. |
| `protocol` | `1`. A client refuses a relay of another protocol. |
| `regions` | Other relays a client may use. Always `[]` on a self-hosted relay; clients require the field. |
| `features` | What the relay offers beyond the protocol; see Features. |
| `version` | The relay program's version, when it names one. |

`GET /v1/ping` answers 204 with no body, for timing a round trip.

## Sockets

All sockets are WebSockets without compression. Text messages are JSON objects except `ping`. A
message, text or binary, is at most 64 KiB; a longer one closes the socket with 1009. Any socket may
send the text `ping` at any time and gets the text `pong`; the relay also sends WebSocket pings and
drops a socket that does not answer.

A host's id is the first 16 bytes of the SHA-256 of its Ed25519 public key, in lowercase base32
without padding: 26 characters of `a-z2-7`. Tokens and nonces are 32 random bytes in base64url.

### Host control socket: `/v1/hosts/<id>`

1. The relay sends `{"type":"challenge","nonce":"<nonce>"}`.
2. Within 10 seconds the host sends
   `{"type":"sign-in","publicKey":"<key>","signature":"<signature>","token":"<credential>"}`, with
   its raw 32-byte Ed25519 public key and a signature over the UTF-8 text

   ```
   kettu-relay/1
   <relay origin>
   <id>
   <nonce>
   ```

   (four lines joined by `\n`, no trailing newline). The origin is the relay's, as the host reached
   it, so a signature cannot be replayed to another relay, id or challenge. The relay checks that
   the key is the id's and the signature verifies, then the credential.
3. The relay sends `{"type":"ready"}`. Another sign-in for the same id later takes this one's place:
   the old socket gets `{"type":"replaced"}` and is closed with 4409.
4. For each device that asks for the host, the relay sends `{"type":"incoming","token":"<token>"}`,
   and the host has 10 seconds to open the accept socket.

Once ready, a host may send `{"type":"token","token":"<credential>"}` to renew its credential, and
`{"type":"profile","profile":{"key":"<x25519>","name":"<name>","platform":"<platform>"}}` (or
`{"type":"profile","profile":null}` to hide itself) to publish its discovery metadata on relays with
the `hosts` feature. Relays without `hosts` accept and ignore `profile` messages. Anything else, or
anything before sign-in, closes the socket with 4400.

Profile field rules:

| Field | Validation |
| --- | --- |
| `key` | The host's raw 32-byte X25519 static public key in base64url without padding (43 characters). |
| `name` | Non-empty display name, trimmed, at most 64 UTF-16 code units, no control characters (`< 0x20` or `0x7f`–`0x9f`). |
| `platform` | Platform identifier matching `^[a-z0-9_-]{1,32}$` (e.g. `darwin`, `linux`, `win32`). |

### Device socket: `/v1/hosts/<id>/connect`

1. Within 10 seconds the device sends `{"type":"connect","token":"<credential>","features":[...]}`.
   The token is what the relay's admission asks for; a self-hosted relay asks for none. The only
   device feature is `drain`.
2. When the host is signed in, the relay tells it `incoming`; once the host opened the accept
   socket, the device gets `{"type":"joined"}`. A host has 32 device slots by default (configurable
   per relay), taken at `connect`: past them the device is closed with 4429. At most 32 more devices
   may wait before their `connect` by default; when another arrives, the one that waited longest is
   closed with 4429.
3. From then on binary messages pass both ways. Until the first binary message from the host's
   side, the pair is held for 10 seconds (a relay setting), then both sockets are closed with 4408,
   so a device the host never answers does not keep a slot. A text message other than `ping` closes both
   sockets with 4400. Either side closing closes the other with 1000, or with the relay's code
   when the relay closed it.

### Accept socket: `/v1/hosts/<id>/accept/<token>`

The host opens it with an `incoming` token. It is joined at once to the device and passes binary
messages. A token that is not one waiting closes it with 4404.

## Close codes

| Code | Reason | When |
| --- | --- | --- |
| 1000 | | The other end of a pair went. |
| 1001 | | The relay is stopping. |
| 1009 | `too_big` | A message over 64 KiB. |
| 1011 | | The relay could not check a credential; try again. |
| 4400 | `malformed` | A message that is malformed or out of turn. |
| 4401 | `unauthorized` | A key that is not the id's, a bad signature, or a credential not taken, such as a wrong or reset access key. |
| 4403 | `forbidden` | A device the relay's admission refuses, or one joined through a host whose credential was revoked. |
| 4404 | `offline` | The host is not signed in, did not accept in time, or the accept token is not one. |
| 4408 | `timeout` | No sign-in or connect within 10 seconds, or a joined pair the host's side did not answer in time. |
| 4409 | `replaced` | Another sign-in for the same id took this one's place. |
| 4429 | `too_many` | Too many connections from an address or to a host in a minute, more than 32 devices at once (or the relay's configured per-host cap), or a waiting device let go for a newer one. |

A refused upgrade is accepted and closed with its code, since a browser cannot read an HTTP status
on a failed WebSocket. Only when the relay is under load does it refuse before the upgrade, with an
HTTP status and `Retry-After`: 503 when it holds as many connections as it takes, or is stopping,
and 429 when one address holds as many as it may, or, while the relay is busy, past the per-minute
limits. A client should try again later, as after 4429. A request on a socket path that is not an upgrade gets 426; an unknown path
gets 404.

## Features

| Feature | Meaning |
| --- | --- |
| `access-key` | Hosts sign in with the relay's access key in `token`; devices bring no token on `/connect`. |
| `hosts` | Hosts may publish a `profile` on their control socket and authorized clients may list online discoverable hosts via `GET /v1/hosts`. |
| `relay-tokens` | The relay verifies short-lived Ed25519-signed `kr1.` relay tokens offline using configured public keys. |
| `regions` | The relay serves a signed regional relay catalog at `GET /v1/regions`. |
| `drain` | The relay is about to stop and tells ready hosts, and joined devices whose `connect` listed `drain`, `{"type":"drain"}`. They move elsewhere and close their sockets themselves. |
| `webhooks` | The relay forwards inbound Bot webhook calls at `/hooks/<entryId>` to hosts connected on `/v1/host`. |
| `sync` | The relay offers a zero-knowledge E2EE sync ciphertext store at `/v1/sync/*`, HTTP-isomorphic with Kettu Cloud sync. |
| `web` | The relay serves the Kettu web client at its own origin, with the pairing page at `/pair`. |

Multi-region deployments may also advertise `reports` for client latency reporting.

## Host discovery (`GET /v1/hosts`)

When a relay advertises `hosts`, clients discover online hosts with:

```http
GET /v1/hosts
Authorization: Bearer <credential>
```

- **In `access-key` mode**: `<credential>` is the relay's access key (`krk_...`), compared in constant
  time. Every currently signed-in host that sent a non-null `profile` is returned. There is no account
  requirement and no per-account device cap.
- **In account token mode**: `<credential>` is a `kr1.` relay token or an account access token verified
  against the configured public keys or verify endpoint. Only currently signed-in, non-expired hosts
  belonging to the **same account** that sent a non-null `profile` are returned. If the host's verified
  grant carries a non-empty token family id, it is returned as `clientId` (always sourced from the verified
  grant, never trusted from the host's `profile` frame).

Response (`200 OK`, `Cache-Control: no-store`, `Vary: Origin`):

```json
{
  "hosts": [
    {
      "id": "eh7ddx5bksrgcytl7bkai36se4",
      "key": "<43-char base64url X25519 public key>",
      "name": "Mac Studio",
      "platform": "darwin",
      "clientId": "optional-token-family-id"
    }
  ]
}
```

- Hosts are sorted ascending by `name`, then by `id`, comparing UTF-16 code units, and capped at 64 entries.
- Error responses are JSON `{"error":"<code>"}` with `Cache-Control: no-store`:
  - `401` `unauthorized` — missing, malformed, revoked, expired, or mismatched credential.
  - `405` `Method Not Allowed` (`Allow: GET, OPTIONS`) — methods other than `GET` / `OPTIONS`.
  - `429` `too_many` — per-address rate limit exceeded (default 120 requests/minute).
  - `503` `unavailable` — upstream token verification failed temporarily.
- Cross-origin browser requests (`Origin` header) receive `Access-Control-Allow-Origin: <origin>` only
  when `<origin>` matches the relay's own origin or an explicitly configured origin in
  `KETTU_RELAY_CORS_ORIGINS` (never `*`).

After selecting a discovered host, the client connects to `/v1/hosts/<id>/connect` (without a token in
`access-key` mode, or with the same account's token in account mode) and performs a Noise_IK handshake
with prologue `"kettu-channel/1 discover"`, followed by commit-then-reveal 6-digit code confirmation
approved by both sides before the host adds the device.

## Bot webhook forwarding (`webhooks`)

When a relay advertises `webhooks` (enabled by default in Domain, Proxy, and Loopback modes), hosts
receive external webhook calls through the relay without any Kettu cloud account:

1. **Host WebSocket (`GET /v1/host?hostId=<id>`, aliased at `/v1/webhooks/host`)**:
   - Authenticate via `Authorization: Bearer <credential>` on upgrade (access key `krk_...` in
     access-key mode, or account token in account mode), or via a first text frame
     `{"type":"auth","token":"<credential>"}` within 10 seconds.
   - Server replies `{"type":"welcome","hostId":"<id>","connectedAt":<unix-ms>}`.
   - Host registers its webhook entries with `{"type":"webhooks","entryIds":["<entryId>", ...]}` (up
     to 100 entries, each `^[A-Za-z0-9_-]{16,64}$`); server replies
     `{"type":"webhooks_result","entryIds":[...],"taken":[...]}`.
   - Keepalive: host sends `{"type":"ping"}` and server answers `{"type":"pong"}`.
2. **Public ingress (`POST | PUT | PATCH /hooks/<entryId>`)**:
   - Body is capped at 64 KiB (`413` `payload_too_large`), query string at 4 KiB (`414` `uri_too_long`).
   - Infrastructure/cookie/proxy headers are stripped; up to 64 headers / 8 KiB are forwarded with
     signature, auth, and event headers prioritized.
   - The relay forwards `{"type":"webhook","deliveryId":"wh_<uuid>","entryId":"...","method":"...","headers":{...},"query":"...","bodyBase64":"...","receivedAt":<unix-ms>}`
     to the owning host (waiting up to the reconnect grace window if the host just disconnected) and
     waits up to 10 seconds for `{"type":"webhook_ack","deliveryId":"...","status":"accepted"|"invalid_signature"|"rate_limited"|"rejected","reason":"..."}`.
   - HTTP responses: `202` (`accepted`), `401` (`invalid_signature`), `404` (`unknown_entry`),
     `405` (`method_not_allowed`), `409` (`rejected`), `429` (`rate_limited`), `503` (`offline` / `timeout`).
   - All webhook secrets and signature checks remain strictly on the Kettu host; the relay never
     stores secrets or request bodies.

## Zero-knowledge E2EE sync store (`sync`)

When a relay advertises `sync` (enabled by default; disable with `KETTU_RELAY_SYNC=off`), authorized
clients store and pull end-to-end encrypted workspace sync blobs without any Kettu cloud account:

- **Authentication**: `Authorization: Bearer <credential>` — the relay access key (`krk_...`,
  single default namespace) in access-key mode, or an account token (isolated per account) in
  account token mode.
- **Endpoints** (wire-compatible with `/api/v1/sync/*`):
  - `GET /v1/sync/status`
  - `GET /v1/sync/items?domain=&since=&includeDeleted=`
  - `GET /v1/sync/items/<domain>/<itemId>`
  - `PUT /v1/sync/items/<domain>/<itemId>` (`X-Sync-Schema-Version`, `X-Sync-Vault-Generation`, optional `If-Match` / `If-None-Match` / `X-Sync-Device-Id`, 2 MiB max blob)
  - `DELETE /v1/sync/items/<domain>/<itemId>` (90-day tombstone, deletes ciphertext blob immediately)
  - `POST /v1/sync/reset` (deletes all blobs, bumps `vaultGeneration`, resets revision cursor)
- **Item ids**: 1–128 runes (at most 240 bytes) of valid UTF-8, any characters except `/` and `\`,
  with no control characters; an id may not be `.` or `..` or contain `..`, since it is used
  verbatim as a blob path segment.
- **Allowed domains**: `settings`, `themes`, `skills`, `mcp`, `workflows`, `commands-roles`,
  `plugins`, `optional`, `memory`, `secrets`, `hosts-network`, `tasks-board`, `client-prefs`.
- All blobs are stored opaque on disk (`0600`) under `<data_dir>/sync/`; the relay never sees
  plaintext or encryption keys.

## Signed relay tokens (`kr1.`)

Relays advertising `relay-tokens` verify short-lived Ed25519 tokens without contacting the account
service on every connection:

```text
kr1.<payload>.<signature>
```

- `<payload>` is unpadded base64url of a UTF-8 JSON object (at most 1024 base64url characters):
  ```json
  { "k": "<key-id>", "a": "<account-id>", "f": "<token-family-id>", "i": 1733572800000, "e": 1733616000000 }
  ```
  - `k`: signing key id matching `^[A-Za-z0-9_-]{1,16}$`.
  - `a`: account id matching `^[A-Za-z0-9_-]{1,64}$`.
  - `f`: client token family id matching `^[A-Za-z0-9_-]{1,64}$`.
  - `i`, `e`: issued-at and expires-at timestamps in Unix milliseconds (`e > i`, `e - i <= 24h`).
- `<signature>` is the unpadded base64url 64-byte Ed25519 signature over the UTF-8 string:
  ```text
  kettu-relay-token/1\n<payload>
  ```
- Relays allow a 5-minute clock-skew grace window past `e` (and before `i`).

## Signed region catalog (`GET /v1/regions`)

Relays advertising `regions` serve `GET /v1/regions` (`HEAD` and `OPTIONS` supported, `ETag` / `If-None-Match`
supported, `Access-Control-Allow-Origin: *`, `Cache-Control: no-cache`) returning:

```json
{
  "key": "<key-id>",
  "payload": "<base64url UTF-8 JSON>",
  "signature": "<base64url 64-byte Ed25519 signature>"
}
```

- `<signature>` is Ed25519 over `"kettu-regions/1\n" + payload`.
- Decoded `<payload>` JSON:
  ```json
  {
    "serial": 1,
    "issuedAt": 1733572800000,
    "place": { "country": "US", "asn": 64512 },
    "regions": [
      {
        "id": "us-west",
        "name": "US West",
        "names": { "en": "US West", "zh-CN": "美国西部" },
        "country": "US",
        "url": "https://us-west.relay.example.com",
        "pin": null,
        "state": "active"
      }
    ],
    "stun": ["stun.example.com:3478"]
  }
  ```
  - `state` is `"active"` or `"probe"`. Regions reached by bare IP set `pin` to the 43-char base64url
    SPKI SHA-256 certificate pin; domain regions set `pin` to `null`.
  - Desktop and daemon clients accept additional custom region signing keys via `KETTU_REGION_KEYS`
    (`id=base64urlKey,...`).

## Self-hosted account service contract

Desktop and daemon clients can point to a compatible self-hosted account service and main relay via
`KETTU_ACCOUNT_URL` and `KETTU_RELAY_URL` (web and mobile builds configure these at build time). To run
`kettu-relay` alongside a self-hosted account service, configure `KETTU_RELAY_TOKEN_KEYS` (or
`KETTU_RELAY_TOKEN_KEYS_FILE`) and/or `KETTU_RELAY_VERIFY_URL`.

### Account service HTTP endpoints expected by Kettu clients

| Method & Path | Auth | Purpose & Response Shape |
| --- | --- | --- |
| `POST /api/oauth/token` | Form (`application/x-www-form-urlencoded`) | OAuth 2.0 token endpoint supporting `grant_type=authorization_code` (PKCE, `client_id` e.g. `kettu-desktop` / `kettu-web`), `grant_type=refresh_token`, and `grant_type=urn:ietf:params:oauth:grant-type:device_code` (`kettu-daemon`). Returns `{"access_token","refresh_token","expires_in"}`. |
| `POST /api/oauth/device` | Form (`client_id`, `client_info` JSON) | RFC 8628 device authorization start for headless daemons. Returns `{"device_code","user_code","verification_uri","verification_uri_complete"?,"expires_in","interval"}`. |
| `POST /api/oauth/revoke` | Form (`token`, `token_type_hint`, `client_id`) | RFC 7009 sign-out / family revocation. |
| `GET /api/v1/me` | `Bearer <access_token>` | Returns `{"account":{"id","email","name","avatarUrl"},"subscription":{"status"},"plan"?,"usage"?,"points"?}`. `plan` (optional) is `{"id","name","maxDevices","storageBytes"}` (`maxDevices` is `null` when unlimited); `usage` (optional) is `{"devices","storageBytes"}`. |
| `GET /api/v1/me/clients` | `Bearer <access_token>` | Returns `{"clients":[{"id","kind","name","os","version"?,"lastUsedAt","current"}]}` (up to 200 items, `lastUsedAt` ISO-8601 or ms). |
| `PATCH /api/v1/me/clients/current` | `Bearer <access_token>` | Optional JSON patch updating `name`, `version`, `os`, `arch`, `deviceId`. |
| `POST /api/v1/relay/token` | `Bearer <access_token>` | Issues a short-lived `kr1.` relay token for relays advertising `relay-tokens`: returns `{"token":"kr1....","expiresAt":<unix-ms>}`. |

### External verify endpoint (`KETTU_RELAY_VERIFY_URL`)

When `KETTU_RELAY_VERIFY_URL` is configured on `kettu-relay`, the relay validates non-`kr1.` Bearer tokens
by sending `GET <KETTU_RELAY_VERIFY_URL>` with `Authorization: Bearer <token>` (and optional
`X-Relay-Verify-Secret: <KETTU_RELAY_VERIFY_SECRET>`, without following redirects):

- `200 OK` JSON in either form:
  - Dedicated format: `{"accountId":"<id>","familyId":"<optional-family-id>","expiresAt":<optional-unix-ms-or-rfc3339>}`
  - `/api/v1/me`-compatible format: `{"account":{"id":"<id>"},"clientId":"<optional-family-id>","expiresAt":<optional-unix-ms-or-rfc3339>}`
- `401` / `403`: token rejected (cached briefly for 1 minute).
- Any other status or redirect: treated as transient verification failure (`503` on HTTP, `1011` on WebSocket).

## Changing the protocol

Protocol 1, everything under `/v1`, only grows. Fields, messages and close codes keep their meaning;
something new is added with a feature in `GET /v1`, and a side that does not know it keeps working.
Every side ignores fields, messages and features it does not know. A change that cannot be made that
way is protocol 2, under `/v2`; relays then serve `/v1` beside it for at least 12 months, and
clients keep speaking 1 for at least 12 months after relays can speak 2. kettu-relay takes nothing
away except in a major version after those 12 months.
