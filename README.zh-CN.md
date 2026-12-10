<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/lockup-horizontal-dark.svg">
    <img src="./assets/lockup-horizontal.svg" alt="Kettu" width="280">
  </picture>
  <br>
  Relay 自建中继
</h1>

<p>
  <a href="https://github.com/KettuAI/relay/releases/latest"><img src="https://img.shields.io/github/v/release/KettuAI/relay?include_prereleases&label=%E7%89%88%E6%9C%AC&style=flat-square&labelColor=3f3f46&color=fa5615" alt="最新版本"></a>
  <a href="https://github.com/KettuAI/relay/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/KettuAI/relay/ci.yml?branch=main&label=CI&style=flat-square&labelColor=3f3f46" alt="CI 状态"></a>
  <a href="./go.mod"><img src="https://img.shields.io/github/go-mod/go-version/KettuAI/relay?label=go&style=flat-square&labelColor=3f3f46&color=0f766e" alt="Go 版本"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/KettuAI/relay?label=%E8%AE%B8%E5%8F%AF%E8%AF%81&style=flat-square&labelColor=3f3f46&color=71717a" alt="开源许可证"></a>
</p>

<h3>部署在你自己服务器上的端到端加密中继。</h3>

<p>
  轻量级单二进制 Go 服务（或 Docker 镜像），无需 Kettu 账号即可在任意网络下连接你的手机、<br>
  浏览器与电脑 —— 中继节点仅原样转发无法解密的密文。
</p>

<p>
  <a href="https://github.com/KettuAI/relay/releases/latest"><b>下载版本</b></a> ·
  <a href="https://github.com/KettuAI/Kettu">桌面端</a> ·
  <a href="./docs/deploy.zh-CN.md">部署指南</a> ·
  <a href="./PROTOCOL.md">通信协议</a> ·
  <a href="https://www.kettu.sh/zh-CN/">官网</a> ·
  <a href="https://www.kettu.sh/zh-CN/docs/">文档</a> ·
  <a href="https://kettu.sh/discord">Discord</a> ·
  <a href="https://t.me/KettuAI">Telegram 群</a> ·
  <a href="https://www.kettu.sh/zh-CN/community/">交流群</a> ·
  <a href="./README.md">English</a>
</p>

</div>

`kettu-relay` 是 [Kettu](https://github.com/KettuAI/Kettu) 的开源自建中继，运行在你自己的服务器上。运行 Kettu 的电脑使用访问密钥连上它后，你的手机、浏览器或其他电脑就能在任何网络环境下经它一键发现并连回这些电脑，完全不需要 Kettu 账号，也不受设备数上限限制。

它只原样转发 Kettu 端到端加密的通信通道（Noise_IK / IKpsk1），看不到你的会话、代码、文件和密钥。整个服务就是一个轻量的 Go 可执行文件或 Docker 镜像，内置网页客户端托管与开箱即用的 `GET /v1/hosts` 发现注册表，并可选对接自建账号服务（`KETTU_RELAY_TOKEN_KEYS` / `KETTU_RELAY_VERIFY_URL`，完整契约见 [PROTOCOL.md](./PROTOCOL.md)）。

## 快速开始

把域名解析到你的服务器，放开 80 和 443 端口，一键安装为 Linux systemd 服务：

```sh
curl -fsSL https://kettu.sh/relay/install | sudo sh -s -- --domain relay.example.com
```

或者使用 Docker 运行：

```sh
docker run -d --name kettu-relay --restart unless-stopped \
  -p 80:80 -p 443:443 \
  -e KETTU_RELAY_DOMAIN=relay.example.com \
  -v kettu-relay:/data \
  ghcr.io/kettuai/relay:latest
docker exec kettu-relay kettu-relay link
```

将终端打印的链接粘贴到 Kettu 的 **设置 › 远程访问 › 中继 › 自己的中继** 即可接入。放在自有反向代理后方、纯 IP 无域名部署、网页端热更新与完整参数配置，请参阅[部署指南](./docs/deploy.zh-CN.md)。

## 开源生态

| 仓库                                                            | 说明                                                                 |
| :-------------------------------------------------------------- | :------------------------------------------------------------------- |
| [**KettuAI/Kettu**](https://github.com/KettuAI/Kettu)           | 桌面工作台（macOS、Windows、Linux）、服务端无头 Daemon 与 Web 客户端 |
| [**KettuAI/ios**](https://github.com/KettuAI/ios)               | 原生 SwiftUI iPhone & iPad 应用（iOS 18+）                           |
| [**KettuAI/android**](https://github.com/KettuAI/android)       | 原生 Kotlin & Jetpack Compose Android 应用（Android 8.0+）           |
| [**KettuAI/relay**](https://github.com/KettuAI/relay)           | 轻量级 Go 自建中继服务（`kettu-relay`）—— _本仓库_                   |
| [**KettuAI/plugins**](https://github.com/KettuAI/plugins)       | 发布于 Kettu Marketplace（`@kettu-labs`）的官方沙箱插件源码          |
| [**KettuAI/workflows**](https://github.com/KettuAI/workflows)   | 发布于 Kettu Marketplace 的官方多 Agent 工作流模板                   |
| [**KettuAI/themes**](https://github.com/KettuAI/themes)         | 官方与社区配色主题库                                                 |

## 社区与安全

- **问题反馈**：欢迎用任意语言提交 [Issue](https://github.com/KettuAI/relay/issues/new)。
- **用户交流群**：加入 [Discord（`kettu.sh/discord`）](https://kettu.sh/discord)、[Telegram 群（`@KettuAI`）](https://t.me/KettuAI)，或访问 [kettu.sh/zh-CN/community](https://www.kettu.sh/zh-CN/community/) 获取最新微信交流群二维码。
- **安全漏洞**：请按 [SECURITY.md](./SECURITY.md) 私密上报。

## 许可证

采用 [AGPL-3.0](./LICENSE) 开源许可。
