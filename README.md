# warp

把 Cloudflare WARP 封装成一个轻量 Docker 容器，对外提供 SOCKS5 代理，TCP 和 UDP 都走 WARP 出口。

- 单个静态二进制，`scratch` 镜像，支持 amd64 / arm64
- 不需要特权、`NET_ADMIN` 或 `/dev/net/tun`，非 root 运行
- TCP 和 UDP 共用一个固定端口，bridge 网络下直接映射即可
- 首次启动自动注册免费 WARP 设备，凭据存在 `/data`，重建容器不会重复注册

## 使用

先阅读 [Cloudflare 服务条款](https://www.cloudflare.com/application/terms/)，同意后把 `.env` 里的 `WARP_ACCEPT_TOS` 设为 `yes`：

```shell
cp .env.example .env
docker compose up -d
```

或直接运行：

```shell
docker run -d --name warp --restart unless-stopped \
  -e WARP_ACCEPT_TOS=yes -v warp-data:/data \
  -p 127.0.0.1:1080:1080/tcp -p 127.0.0.1:1080:1080/udp \
  ghcr.io/kingroyal78/warp:latest
```

验证，输出应包含 `warp=on`：

```shell
curl -x socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

mihomo 客户端示例（`udp: true` 才会转发 UDP）：

```yaml
proxies:
  - { name: warp, type: socks5, server: 127.0.0.1, port: 1080, udp: true }
```

## 配置

| 变量 | 默认 | 说明 |
|---|---|---|
| `WARP_ACCEPT_TOS` | 空 | 设为 `yes` 才会注册设备；已有凭据时不需要 |
| `SOCKS_PORT` | `1080` | TCP / UDP 共用端口 |
| `SOCKS_USER` / `SOCKS_PASS` | 空 | 同时设置则启用认证 |
| `ADVERTISE_ADDR` | 空 | UDP 中继地址，`IP` 或 `IP:端口`，见下 |
| `UDP_TIMEOUT` | `60s` | UDP 会话空闲多久后回收 |
| `WARP_DNS` | `1.1.1.1,1.0.0.1` | 在隧道内使用的 DNS |
| `WARP_HTTP2` | `false` | 出站 UDP 443 被封时设为 `true`，改走 TCP |

## 注意

- **对外开放前必须设账号密码。** Docker 发布的端口会绕过 ufw 等防火墙规则，且 SOCKS5 本身不加密。
- **端口映射两边要一致**，例如 `-e SOCKS_PORT=2080 -p 2080:2080/tcp -p 2080:2080/udp`。
  不一致时用 `ADVERTISE_ADDR=宿主机IP:外部端口`，否则 UDP 不通。
- 少数客户端不接受 `0.0.0.0` 作为 UDP 中继地址，表现为 TCP 通而 UDP 不通，这时设 `ADVERTISE_ADDR=宿主机IP`。
- 启用认证后，UDP 按来源 IP 放行：只要某个 IP 有已认证的 UDP 关联，同一 IP 的其他进程也能用。
- 用目录代替命名卷时，先 `chown 65532:65532` 该目录。

隧道部分使用 [usque](https://github.com/Diniboy1123/usque)（MIT），是 WARP 协议的第三方实现，与 Cloudflare 无关。
