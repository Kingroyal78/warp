# 方案

一个 Go 进程：SOCKS5 服务 → 用户态协议栈（gVisor netstack）→ MASQUE 隧道（usque）→ Cloudflare WARP。

    main.go           配置、启动、健康检查
    internal/socks    SOCKS5：认证、CONNECT、UDP ASSOCIATE
    internal/warp     设备注册、凭据、隧道、隧道内 DNS

## 关键决定

- **不用官方客户端**：代理模式的文档没有说明支持 UDP，且只监听 127.0.0.1；全隧道模式需要 NET_ADMIN 和 TUN，镜像也大。
- **自己写 SOCKS5**：sing-box、Xray、go-socks5 给每次 UDP 关联分配随机端口，Docker 无法预先映射。
  这里所有关联共用一个端口，并回 `0.0.0.0` 让客户端改用代理服务器地址。
- **UDP 会话按“源 IP:端口”区分**：经 docker-proxy 进来的客户端源 IP 相同，不能靠 IP 猜属于哪个关联。
- **先确认 `/data` 可写再注册**，失败在进程内退避重试，避免反复重启产生大量废弃设备。

## 状态

- [x] SOCKS5 服务与单元测试（TCP、UDP、IPv6、认证、并发客户端、超时回收、畸形包）
- [x] 隧道、注册、健康检查的代码
- [x] 镜像与 GitHub CI
- [x] 真实 WARP：`warp=on`、断网恢复后自动重连、重建容器沿用原设备
- [x] 从宿主机和其他容器使用 UDP：DNS、STUN、20 个并发客户端
- [x] 大于隧道 MTU（1280）的 UDP 包：QUIC 探测发出 1400 字节，分片后正常送达
- [ ] 从另一台机器使用 UDP
- [ ] 完整的 HTTP/3 连接、arm64 镜像实际运行

## 风险

- usque 非官方，Cloudflare 改协议可能失效；版本已锁定在 go.mod。
- 免费 WARP 的出口 IP 是共享的且不固定，部分网站会拦截。
- 实测同一 UDP 套接字访问不同目标时出口 IP 不同，依赖打洞的 P2P 应用可能连不上。
