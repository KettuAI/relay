<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/lockup-horizontal-dark.svg">
    <img src="./assets/lockup-horizontal.svg" alt="Kettu" width="280">
  </picture>
  <br>
  Relay
</h1>

<p>
  <a href="https://github.com/KettuAI/relay/releases/latest"><img src="https://img.shields.io/github/v/release/KettuAI/relay?include_prereleases&label=release&style=flat-square&labelColor=3f3f46&color=fa5615" alt="Latest release"></a>
  <a href="https://github.com/KettuAI/relay/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/KettuAI/relay/ci.yml?branch=main&label=CI&style=flat-square&labelColor=3f3f46" alt="CI status"></a>
  <a href="./go.mod"><img src="https://img.shields.io/github/go-mod/go-version/KettuAI/relay?label=go&style=flat-square&labelColor=3f3f46&color=0f766e" alt="Go version"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/KettuAI/relay?style=flat-square&labelColor=3f3f46&color=71717a" alt="License"></a>
</p>

<h3>Your own end-to-end encrypted relay for Kettu.</h3>

<p>
  A lightweight single-binary Go server (or Docker image) that joins your phone, browser, and computers<br>
  from any network without a Kettu account — forwarding only ciphertext it cannot read.
</p>

<p>
  <a href="https://github.com/KettuAI/relay/releases/latest"><b>Releases</b></a> ·
  <a href="https://github.com/KettuAI/Kettu">Desktop App</a> ·
  <a href="./docs/deploy.md">Deployment Guide</a> ·
  <a href="./PROTOCOL.md">Protocol</a> ·
  <a href="https://www.kettu.sh">Website</a> ·
  <a href="https://www.kettu.sh/docs/">Docs</a> ·
  <a href="https://kettu.sh/discord">Discord</a> ·
  <a href="https://t.me/KettuAI">Telegram</a> ·
  <a href="https://www.kettu.sh/community/">Community</a> ·
  <a href="./README.zh-CN.md">简体中文</a>
</p>

</div>

`kettu-relay` is a self-hosted relay for [Kettu](https://github.com/KettuAI/Kettu) that runs on your own server. Computers running Kettu connect to it with its access key, and your phone, browser, or other computers discover and reach them through it from any network — with no Kettu account required and no device-count limit.

It only forwards Kettu's end-to-end encrypted channel (Noise_IK / IKpsk1), so it never sees your sessions, code, files, or keys. It ships as a single Go binary or a small Docker image, hosts the Kettu web client, supports built-in host discovery (`GET /v1/hosts`) out of the box via access key, and optionally plugs into a self-hosted account service via `KETTU_RELAY_TOKEN_KEYS` / `KETTU_RELAY_VERIFY_URL` (full contract in [PROTOCOL.md](./PROTOCOL.md)).

## Quick Start

Point a domain at your server, open ports 80 and 443, and install it as a systemd service on Linux:

```sh
curl -fsSL https://kettu.sh/relay/install | sudo sh -s -- --domain relay.example.com
```

Or run it in Docker:

```sh
docker run -d --name kettu-relay --restart unless-stopped \
  -p 80:80 -p 443:443 \
  -e KETTU_RELAY_DOMAIN=relay.example.com \
  -v kettu-relay:/data \
  ghcr.io/kettuai/relay:latest
docker exec kettu-relay kettu-relay link
```

Paste the printed link into Kettu under **Settings › Remote access › Relay › Your own relay**. Running behind your own reverse proxy, using an IP address without a domain, live web client updates, and all configuration options are covered in the [deployment guide](./docs/deploy.md).

## Open-Source Ecosystem

| Repository                                                      | Description                                                                                    |
| :-------------------------------------------------------------- | :--------------------------------------------------------------------------------------------- |
| [**KettuAI/Kettu**](https://github.com/KettuAI/Kettu)           | Desktop workbench (macOS, Windows, Linux), headless daemon, and web client                     |
| [**KettuAI/ios**](https://github.com/KettuAI/ios)               | Native SwiftUI app for iPhone and iPad (iOS 18+)                                               |
| [**KettuAI/android**](https://github.com/KettuAI/android)       | Native Kotlin & Jetpack Compose app for Android (Android 8.0+)                                 |
| [**KettuAI/relay**](https://github.com/KettuAI/relay)           | Lightweight Go self-hosted relay server (`kettu-relay`) — _this repository_                    |
| [**KettuAI/plugins**](https://github.com/KettuAI/plugins)       | Official sandboxed plugins published to the Kettu Marketplace (`@kettu-labs`)                  |
| [**KettuAI/workflows**](https://github.com/KettuAI/workflows)   | Official multi-agent workflow definitions for the Kettu Marketplace                            |
| [**KettuAI/themes**](https://github.com/KettuAI/themes)         | Community and official color themes catalog                                                    |

## Community & Security

- **Issues & feedback**: Open an [issue](https://github.com/KettuAI/relay/issues/new) in any language.
- **Community**: Join [Discord (`kettu.sh/discord`)](https://kettu.sh/discord), the [Telegram group (`@KettuAI`)](https://t.me/KettuAI), or get the latest WeChat group QR code at [kettu.sh/community](https://www.kettu.sh/community/).
- **Security**: Report vulnerabilities privately as described in [SECURITY.md](./SECURITY.md).

## License

[AGPL-3.0](./LICENSE).
