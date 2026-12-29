# Running kettu-relay

How to run the relay on your own server, connect Kettu to it, and every setting. [简体中文](./deploy.zh-CN.md)

## Run it

Point a domain at your server, open ports 80 and 443, and run:

```sh
docker run -d --name kettu-relay --restart unless-stopped \
  -p 80:80 -p 443:443 \
  -e KETTU_RELAY_DOMAIN=relay.example.com \
  -v kettu-relay:/data \
  ghcr.io/kettuai/relay:latest
```

The relay gets and renews its certificate from Let's Encrypt by itself. The image (amd64 and Arm) runs as an unprivileged user and writes only to `/data`. Port 80 is only for Let's Encrypt's challenge and the redirect to https; with `KETTU_RELAY_HTTP_LISTEN=off` the relay answers the challenge on 443 alone.

Then print the relay's link, which holds its address and access key:

```sh
docker exec kettu-relay kettu-relay link
```

```
https://relay.example.com#key=krk_...
```

> [!IMPORTANT]
> Anyone who has the link can sign computers in to your relay. Keep it to yourself, and if it ever ends up in a log or a chat you do not control, run `kettu-relay key reset` and paste the new link into each computer.

The first start prints the full link once; later starts log the address with the key masked (`krk_…3hT9`). Running `kettu-relay link` before the first start keeps the key out of the logs altogether.

## Other ways to run it

### Behind your own proxy

If Caddy, nginx or a tunnel already serves https on the server, run the relay on a local port and tell it the address people use:

```sh
KETTU_RELAY_URL=https://relay.example.com kettu-relay
```

It listens on `127.0.0.1:8798` (change it with `KETTU_RELAY_LISTEN`). With Caddy:

```
relay.example.com {
	reverse_proxy 127.0.0.1:8798
}
```

nginx needs WebSocket upgrades passed on:

```nginx
location / {
    proxy_pass http://127.0.0.1:8798;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 1h;
}
```

The relay takes the client's address from `X-Forwarded-For` only when the request comes from a trusted proxy: by default loopback addresses, or the addresses and CIDR ranges in `KETTU_RELAY_TRUSTED_PROXIES`. Behind a proxy the relay also takes connections only from those addresses and refuses the rest, since its own port serves plain http.

In Docker, set `KETTU_RELAY_TRUSTED_PROXIES` to your proxy's network and `KETTU_RELAY_LISTEN=:8798`, and keep that port unpublished, reachable only by the proxy. The relay notes this in its log whenever it listens on an address other than loopback.


### On an IP address alone

Without a domain, the relay makes its own certificate and prints its pin, the SHA-256 of its public key, which goes into the link:

```sh
docker run -d --name kettu-relay --restart unless-stopped \
  -p 443:443 \
  -e KETTU_RELAY_IP=203.0.113.7 \
  -v kettu-relay:/data \
  ghcr.io/kettuai/relay:latest
```

The link then reads `https://203.0.113.7#key=krk_...&pin=...`, and Kettu trusts the relay by that pin instead of a certificate authority. The desktop app, the daemon and the iPhone app can use such a relay. A browser cannot pin a certificate, so it needs a relay with a domain, and the relay serves no web client on an IP address.


### With systemd

The install script does it all on Linux: it downloads the latest release from Kettu's download service, or from the [releases](https://github.com/KettuAI/relay/releases) on GitHub when that fails, checks it against `SHA256SUMS`, creates the `kettu-relay` user, installs the program and the unit in [`deploy/kettu-relay.service`](../deploy/kettu-relay.service), writes the settings to `/etc/kettu-relay.env`, starts the service and prints the link. Give one of `--domain`, `--ip` and `--url`:

```sh
curl -fsSL https://kettu.sh/relay/install | sudo sh -s -- --domain relay.example.com
```

Run it again to update the program; the settings and the access key stay. `--version X.Y.Z` installs a given version, and `--no-service` (or running it on macOS) installs the program only.

To do it by hand, download the archive for your system from the [releases](https://github.com/KettuAI/relay/releases), check it against `SHA256SUMS`, unpack it, and follow the steps in the unit's header. Each archive holds the program, its license and `THIRD_PARTY_NOTICES.txt`.

Run the relay's commands as its user, so they read the same files:

```sh
sudo -u kettu-relay sh -c 'set -a; . /etc/kettu-relay.env; kettu-relay link'
```


### On one computer, to try it

With none of `KETTU_RELAY_DOMAIN`, `KETTU_RELAY_URL` and `KETTU_RELAY_IP` set, the relay serves plain http on `127.0.0.1:8798` only, for trying it out with Kettu on the same computer:

```sh
go run github.com/KettuAI/relay/cmd/kettu-relay@latest
```

Plain http is never served on any other address, since the access key crosses the network.


## Connect Kettu

- **On each computer**: in Kettu, open **Settings › Remote access › Relay**, enable **Your own relay**, paste the link and choose **Use this relay**. Kettu checks the relay and the key before it switches.
- **On a server running Kettu's daemon**: `kettu relay use '<link>'`, or set `KETTU_RELAY_LINK` to the link, which is checked and used at every start. `kettu relay status` shows the relay in use.
- **Discovering computers without a Kettu account**: `kettu-relay` advertises the `hosts` feature by default and serves `GET /v1/hosts` authenticated by the relay's access key, with **no device-count limit**. Keep **Discoverable** enabled on each host; other computers using the same relay link, the relay's own web client (by entering the access key), and the iOS / Android / HarmonyOS apps (via **Add computer › Find on your own relay**) can list online hosts and pair in one click with 6-digit code confirmation.
- **Your devices**: you can also add devices with a pairing link or QR code as usual; pairing codes carry your relay address, never its access key. Devices online when you switch move over at once, and they need no Kettu account.

A computer can run the official Kettu relay and your own relay independently or use your own relay alone.

## Self-hosted account / token mode (optional)

If you run your own compatible account service alongside `KETTU_ACCOUNT_URL` and `KETTU_RELAY_URL`, configure `kettu-relay` in account token mode instead of access-key mode by setting `KETTU_RELAY_TOKEN_KEYS` (or `KETTU_RELAY_TOKEN_KEYS_FILE`) for offline Ed25519 `kr1.` relay-token verification and/or `KETTU_RELAY_VERIFY_URL` for online token verification. In account token mode, hosts and devices are strictly isolated per account and `GET /v1/hosts` lists only the caller's own hosts. See [PROTOCOL.md](../PROTOCOL.md) for the full wire and account API contract.

## Commands

| Command | What it does |
| --- | --- |
| `kettu-relay` | Runs the relay. The first start prints its link; later ones log it with the key masked. |
| `kettu-relay link` | Prints the full link, making the access key if there is none yet. |
| `kettu-relay key reset` | Makes a new access key. A running relay cuts off the computers signed in with the old key within a few seconds; paste the new link into each. |
| `kettu-relay web update` | Checks for a newer web client right away and switches to it without restarting a running relay or dropping connections (or updates the copy on disk when the relay is stopped). |
| `kettu-relay version` | Prints the version. |

In Docker, run them in the container: `docker exec kettu-relay kettu-relay link`.

## Settings

All settings are environment variables. Set at most one of the first three, which decide how the relay gets its certificate.

| Variable | Default | Meaning |
| --- | --- | --- |
| `KETTU_RELAY_DOMAIN` | | Serve https for this domain with a Let's Encrypt certificate. |
| `KETTU_RELAY_URL` | | Serve plain http behind your proxy; this is the https address people use. |
| `KETTU_RELAY_IP` | | Serve https at this IP address with a self-signed certificate. |
| `KETTU_RELAY_LISTEN` | `:443`, or `127.0.0.1:8798` behind a proxy or on one computer | The address to listen on. With a domain or an IP, a port other than 443 becomes part of the relay's address. |
| `KETTU_RELAY_HTTP_LISTEN` | `:80` | With a domain: Let's Encrypt's http challenge and the redirect to https. `off` for none. |
| `KETTU_RELAY_DATA` | `/data` in Docker, else the user's config directory | Where the key, certificates and web client are kept. |
| `KETTU_RELAY_ACCESS_KEY` | | The access key, instead of the key file. It is never printed in full, and `kettu-relay key reset` cannot change it. |
| `KETTU_RELAY_ACME_EMAIL` | | An address Let's Encrypt may write to about the certificate. |
| `KETTU_RELAY_TRUSTED_PROXIES` | loopback behind a proxy, else none | Addresses and CIDR ranges whose `X-Forwarded-For` is believed. |
| `KETTU_RELAY_WEB` | `on` | `off` stops serving the web client. |
| `KETTU_RELAY_DISCOVERY` | `on` | `off` disables `GET /v1/hosts` host discovery and removes `hosts` from `GET /v1`. |
| `KETTU_RELAY_WEBHOOKS` | `auto` (`on` for Domain/Proxy/Loopback, `off` for IP) | `on` or `off` toggles Bot webhook ingress (`/v1/host` and `/hooks/<entryId>`) and the `webhooks` feature. |
| `KETTU_RELAY_WEBHOOKS_PER_MINUTE` | `60` | Per-IP per-minute rate limit for `/hooks/<entryId>`. |
| `KETTU_RELAY_WEBHOOK_ENTRY_PER_MINUTE` | `120` | Per-entry per-minute rate limit for `/hooks/<entryId>`. |
| `KETTU_RELAY_WEBHOOK_GRACE` | `30` | Seconds to hold an inbound webhook call while a recently disconnected host reconnects. |
| `KETTU_RELAY_SYNC` | `on` | `off` disables the zero-knowledge E2EE sync ciphertext store (`/v1/sync/*`) and removes `sync` from `GET /v1`. |
| `KETTU_RELAY_SYNC_QUOTA` | `2GB` | Per-namespace sync ciphertext quota (e.g. `512MB`, `10GB`, or `unlimited`). |
| `KETTU_RELAY_SYNC_MAX_ITEMS` | `20000` | Maximum active sync items per namespace. |
| `KETTU_RELAY_TOKEN_KEYS` | | JSON object `{"<kid>":"<base64url Ed25519 public key>"}` enabling account token mode with offline `kr1.` verification (cannot be combined with `KETTU_RELAY_ACCESS_KEY`). |
| `KETTU_RELAY_TOKEN_KEYS_FILE` | | Path to a JSON file with the same format as `KETTU_RELAY_TOKEN_KEYS`. |
| `KETTU_RELAY_VERIFY_URL` | | HTTPS (or loopback HTTP) endpoint used to verify non-`kr1.` account tokens in account token mode (see [PROTOCOL.md](../PROTOCOL.md)). |
| `KETTU_RELAY_VERIFY_SECRET` | | Optional shared secret sent in `X-Relay-Verify-Secret` to `KETTU_RELAY_VERIFY_URL`. |
| `KETTU_RELAY_CORS_ORIGINS` | | Comma-separated list of extra HTTPS (or loopback HTTP) browser origins allowed to call `GET /v1/hosts` cross-origin. |
| `KETTU_RELAY_CONNECTIONS_PER_MINUTE` | `120` | New connections a minute from one address. |
| `KETTU_RELAY_DEVICES_PER_MINUTE` | `60` | New device connections a minute to one computer from one address. |
| `KETTU_RELAY_MAX_CONNECTIONS` | `4096` | Connections the relay holds at once; past it new ones are refused with 503. |
| `KETTU_RELAY_MAX_CONNECTIONS_PER_ADDRESS` | `64` | Connections one address holds at once; past it new ones are refused with 429. |
| `KETTU_RELAY_MAX_PENDING_DEVICES` | `32` | Devices waiting to connect to one computer; past it the one that waited longest is let go. |
| `KETTU_RELAY_JOIN_TIMEOUT` | `10` | Seconds a connected device has before the computer answers it, else both sides are closed. |

Each computer may have 32 devices connected at once, a message may be up to 64 KiB, and a computer or device has 10 seconds to sign in or connect, as the protocol sets. Devices bring no key, so these limits are what keep strangers who know a computer's id from filling its slots or the relay: the slots of a computer's real devices are not taken by connections that never pair.


## What the relay sees

- **What it sees**: the address a connection comes from, a computer's relay id (derived from the computer's public key), and the size and timing of the encrypted messages it passes.
- **What it does not**: what is in them. The channel is encrypted between the computer and the device, and the computer decides which devices it talks to.
- **What it keeps**: nothing about connections on disk, and no ids or addresses in its log. On disk it keeps only its access key, its certificates (with the Let's Encrypt account), a copy of the web client, and when enabled the Bot webhook route cache (`webhooks.json`) and encrypted sync blobs (`sync/`), all in a data directory kept at mode 0700. `webhooks.json` is an automatically rebuilt cache and can be safely deleted (or if damaged, is quarantined on startup and rebuilt as hosts reconnect). If a sync namespace's `index.json` is damaged, `POST /v1/sync/reset` keeps the corrupt copy aside and resets the namespace; the other devices then ask before they sync with it again. It refuses to start when the key file or a private key can be read by other users, or when the data directory belongs to another user.

## The web client

So that a browser can reach your computers through your relay, the relay serves Kettu's web client at its own address. When it starts, and every day after, it downloads the web client built for relays from the latest [Kettu release](https://github.com/KettuAI/Kettu/releases) on GitHub, or from Kettu's download service when GitHub cannot be reached, checks it against the release's SHA-256 checksums and unpacks it into its data directory. Run `kettu-relay web update` (or `docker exec kettu-relay kettu-relay web update`) to check and switch right away without restarting the relay. When a download fails it keeps serving the copy it has; before it ever got one, it serves none and says so in its log.

A computer's **Add device** then gives browsers a link to `https://<your relay>/pair#...`. The page talks only to its own origin, the relay, and pairs and runs sessions like the hosted web client.

Whoever runs a relay can change the pages it serves, so a browser that opens the web client through a relay trusts the relay's operator; on your own relay, that is you. The desktop and iPhone apps do not depend on it.

## Versions

kettu-relay follows [semantic versioning](https://semver.org): fixes are patch versions, new features minor versions, and anything taken away a major version. It serves relay protocol 1, described in [PROTOCOL.md](../PROTOCOL.md), which only grows. See [CHANGELOG.md](../CHANGELOG.md) for each version.

## Build from source

```sh
go build ./cmd/kettu-relay
go test -race ./...
```

The relay uses Go's standard library, `golang.org/x/crypto` for Let's Encrypt and `github.com/coder/websocket`. Their licenses are in [`THIRD_PARTY_NOTICES.txt`](../THIRD_PARTY_NOTICES.txt), made by `scripts/notices.sh`. The package `github.com/KettuAI/relay/relay` is the relay itself, with who may sign in left to an `Admission`, so other programs can build on it.
