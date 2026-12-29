# Qcc_Gateway

Post-quantum remote administration for Linux servers. A replacement for day-to-day SSH: terminal, files and port forwarding over **ML-KEM-1024 + ML-DSA-87 + AES-256-GCM** (QCC-SSL). Client: [qcc_term](https://github.com/qccio/qcc_term).

用后量子加密管理 Linux 服务器，日常替代 SSH：终端、文件、端口转发。客户端是 Qcc_term。

## 安装 / Install

需要：使用 systemd 的 Linux（x86_64 / aarch64），内存 1 GB 以上，root。不需要安装 Java。

**方法一：用 Qcc_term。** 点 + → 部署新 VPS，输入一次 root 密码，自动完成安装、上传公钥和登录。

**方法二：手工。**
```bash
curl -fsSL https://github.com/qccio/qcc_gateway/releases/latest/download/get.sh | sh
```
1. 在 Qcc_term 的设置里导出公钥文件（如 `wang.dsapublic`），上传到服务器。
2. `qccgw add wang.dsapublic`
3. `qccgw info`，把输出的 `qccgw://…` 粘贴到 Qcc_term。

没有公钥时，网关只等待，不监听端口。

## 日常 / Operations

| 命令 | 作用 |
|---|---|
| `qccgw status` / `log` / `restart` | 状态、日志、重启 |
| `qccgw keys` / `add` / `remove` | 查看、添加、删除维护者的公钥 |
| `qccgw upgrade` | 升级；新版本必须有发布者的 ML-DSA-87 签名，启动失败自动退回 |
| `qccgw ssh off` → `confirm` | 关闭 SSH；10 分钟内没有从 Qcc_term 确认就自动恢复 |
| `qccgw mail login` / `test` | 每次登录立即发邮件通报；用 Qmail 手机授权，见下 |
| `qccgw blocked` / `unblock <IP 或 all>` | 查看被封锁的来源、解除封锁 |
| `qccgw audit` | 核对审计日志的哈希链 |

配置：`/var/lib/qccgateway/gateway.properties`（说明见 `gateway.properties.example`）。公钥：`/var/lib/qccgateway/authorized/`。

## 登录邮件 / Login alerts

1. 准备一个专门的 Qmail 发件邮箱，在手机 Qmail 里用「授权登录」生成授权码。
2. 在服务器上执行 `qccgw mail login`，粘贴授权码，输入密码和收件人，自动发送测试邮件。

立即通报：登录成功、会话换了来源 IP、证书名单或设置变化、网关启动，以及下面的监控事件。登录失败和被封锁的来源每 10 分钟汇总。

- 不想每次登录都收到邮件时，可以选择每天一次或指定时段。有入侵迹象或服务已受影响的事件不等时段，总是立即发送：从新的国家登录、证书或设置被修改、新端口、可疑程序、负载过高、流量异常、磁盘不足。
- 每日报告：登录、负载、流量、端口映射的访问量、需要处理的端口。
- 登录记录会标出第一次出现的国家和网络，只提醒，不拦截。

配置在 `/var/lib/qccgateway/mail.properties`，修改后自动生效。

## 端口与监控 / Ports and monitoring

Qcc_term → 网关设置 → 概览、监控。

**识别端口。** 网关在本机对每个端口主动握手一次，认出 QCC-SSL、TLS、明文 HTTP、SSH、数据库等，不看流量特征。能按 QCC-SSL 应答只说明它会说这种协议；标记时填写 nodeId，网关才核对它的签名。按程序名认出的数据库不去连接。标记绑定程序，换了程序自动失效并重新提醒。

**停止程序。** 系统服务用 systemctl，其他程序先请求结束，10 秒没有响应再强制结束。网关自己、SSH、系统核心服务和容器由服务器端拒绝。

**禁止外部访问。** 程序继续运行，只有本机能访问；重启后仍有效。需要 `nft` 命令，规则在单独的表 `inet qccgw` 里，不改动 ufw、firewalld 的规则。手工清除：`nft delete table inet qccgw`，并删除 `/var/lib/qccgateway/ports.json` 里的 blocked。

| 监控 | 默认条件 | 处理 |
|---|---|---|
| CPU 偏高 / 过高 | 高于 80% 持续 10 分钟 / 高于 90% 持续 5 分钟 | 通报 / 通报，并让访客收到 503 |
| 内存过高 | 高于 95% 持续 5 分钟 | 同“过高” |
| 恢复 | CPU 低于 75%（内存 85%）持续 5 分钟 | 自动放开 |
| 磁盘 | 剩余不到 10%，并且少于 20 GB | 通报 |
| 流量 | 10 分钟平均超过 7 天平均的 3 倍，并且高于 20 Mbps | 通报，需要先记录满一天 |
| 新端口、端口换了程序 | 连续两次（约 2 分钟）看到 | 通报一次 |
| 从 /tmp、/dev/shm 或内存文件运行的程序 | 同上 | 每天最多通报一次 |

503 只给不在名单里的访客；名单里的证书和管理登录不受影响。TCP 映射返回“节点繁忙”。设置在 `/var/lib/qccgateway/watch.properties`，修改后一分钟内生效。

监控是为了尽早发现问题，不能阻止已经拿到 root 的攻击者。

## 网站 / Websites
Qcc_term → 网关设置 → 端口映射，把只监听 127.0.0.1 的网站放到一个单独的 QCC-SSL 端口（例如 8443）。用 Qcc_term 的“在浏览器打开”，或用浏览器插件打开 `httpqs://<nodeId>@<主机>:8443/`。

浏览器插件不能直接使用 TCP，所以网站端口同时接受 WebSocket（路径 `/qssl`），里面仍然是完整的 QCC-SSL。管理端口 9443 不接受 WebSocket。

## 中转 / Relay

让这台服务器替别人连接另一台 Qcc_Gateway，例如只有 IPv4 的电脑访问只有 IPv6 的服务器。默认关闭；在 Qcc_term → 网关设置 → 中转 里选择“只允许名单”或“对外开放”，两种都必须用证书登录。

- 客户端与目标在中转流里直接握手，中转只看到密文，也冒充不了目标。
- 双向逐帧核对 QCC-SSL 格式；目标没有以 QCC-SSL 应答之前，最多只送出一条握手消息。不能当普通代理使用。
- 不连接本机、内网和 1024 以下的端口。内网目标需要写进 `allowTargets`。
- 每张证书最多 16 条连接、每分钟 60 次、默认 20 Mbps。
- 目标看到的来源 IP 是中转服务器。它若因登录失败被目标封锁，经同一中转的其他人也会受影响，所以公共中转与自用中转最好分开。

## 数据来源 / Attribution

登录记录与邮件里的国家由离线数据判断：[IP Geolocation by DB-IP](https://db-ip.com)（CC BY 4.0）。

## 安全设计 / Security

- 两个进程：监听公网的进程以无特权用户 `qccgw` 运行，看不到管理会话的内容，也冒充不了管理端；root 进程只在本机 Unix 套接字上工作。
- 每台服务器有自己的身份 adminId，客户端每次连接都验证它的签名。服务器重装后身份改变，客户端会拒绝连接，直到你重新部署。
- 每次会话使用新的 ML-KEM 密钥，长连接自动换钥。会话最长 6 小时。
- 文件操作由 Linux 内核按登录的用户判断权限。
- 边界：拿到服务器 root 的攻击者能控制网关本身。

### 来源封锁 / Blocking

10 分钟内，同一来源（IPv6 按 /64）：

| 行为 | 次数 | 处理 |
|---|---|---|
| 签名错误，或公钥与地址不符 | 3 | 封 1 小时，7 天内再犯封 24 小时 |
| 证书未授权（登录、受限网站、中转名单） | 3 | 同上；每次失败都会告诉对方还剩几次 |
| 握手到一半不继续 | 10 | 同上 |

- 对管理端口和全部网站端口同时生效，重启后仍有效。已登录会话的断线恢复不受影响。
- 同一办公室、手机网络或中转后面的人共用一个来源 IP，会一起被封。把自己封在外面时：换一个网络，或在服务器控制台执行 `qccgw unblock <IP>`。
- 访客登录成功一次只抵消一次“握手没有完成”，不会清零；名单里的证书登录成功才清零。
- 所有陌生来源合计：每个 CPU 核每秒 60 次新握手。维护者登录过的来源和断线恢复不受这一条限制。
- 来源限制：每分钟 60 次握手；未登录完的管理连接 4 条（10 秒超时）；不在名单里的访客 64 条连接，5 分钟没有打开网页就断开。
- 这些限制针对单个或少量来源。大规模分布式流量攻击需要机房或上游清洗。

报告漏洞：dev@qccio.com

## 自己编译 / Build

需要 JDK 25。`libs/qccauth.jar` 由 [qccauth](https://github.com/qccio/qccauth) 编译得到。
```bash
./gradlew jar
bash deploy/pack.sh
```
正式版由发布者在自己的电脑上编译、签名并上传：`bash deploy/release.sh`。发布者地址 `QXwepeSPEVNS4F22QL4xKTMgDyv8cwode8`。GitHub Actions 只负责编译和自检，不发布。

自己编译的版本用 `qccgw upgrade --unsigned 安装包` 安装。测试：`java -cp build/libs/qcc_gateway.jar qcc.gateway.test.GatewaySelfTest`。

## License

Apache-2.0
