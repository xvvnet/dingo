# Dingo 隐私声明

2026 年 12 月 29 日更新 · [English](#dingo-privacy-notice)

Dingo 是一套开源、可自行部署、集中管理的 VPN 与代理软件，包含客户端、服务端和管理后台。任何人都可以部署自己的实例，管理自己的用户、节点和路由规则。

**Dingo 开源项目提供软件，不提供公共 VPN 或代理服务，也不运营统一的用户账号系统。** 你的账号属于所连接的实例。使用自己的实例时，客户端不会另行把你的账号、设备、用量或连接记录发送给项目维护者。项目没有集中收集各个实例用户信息的后台。项目维护者不会出售 VPN 用户信息、将其用于广告或向第三方披露以供其自行使用。

## 谁能看到你的信息

登录前请核对客户端显示的服务器地址。有些安装包会预填地址，你可以更换服务。自行部署时，你管理自己的服务器。使用他人提供的账号或设置链接时，对方管理该实例。即使管理员同时也是项目维护者，其访问权限也来自所管理的实例。

| 功能 | 所选实例处理的信息和用途 |
| --- | --- |
| 接入与登录 | 自动获取服务公钥时，客户端先向该地址请求公钥，无需账号或密码。登录时，服务器用邮箱和密码验证身份。标准服务端保存密码哈希，管理后台不显示密码。 |
| 设备与配置管理 | 管理员可查看账号邮箱、设备标识、登录与最近在线时间、连接状态、配置版本及生效结果。依平台和版本，还可查看设备名称、机型、系统版本、架构及客户端版本，用于识别设备、分配配置和撤销访问。 |
| 用量与连接 | 管理员可按账号、设备和时段查看收发流量。macOS 和 Windows 客户端登录后默认向所连接的实例提供连接样本，1.7.0 之后的 iOS 和 Android 客户端也采用这一行为。管理员可查看部分已结束的连接，并在打开实时视图时查看活跃连接。记录可能包含域名、起止时间、流量、协议、匹配规则、线路、出口、状态和建连耗时。域名可能反映你的浏览活动。 |
| 故障日志 | 登录后，各平台客户端默认向所连接的实例发送 Dingo 自身的结构化故障记录：时间、级别、模块、固定的事件代码及原因分类和次数，用于排障。管理员可临时开启某台设备的调试级记录，最长 10 分钟。引擎自身的健康检查显示节点或节点组异常时，还会记录配置中的节点名、组名和异常类别。除这些名称外，记录不包含系统日志、原始错误文本、凭据、配置内容、域名或网络正文。 |

**1.7.0 移动端（iOS 和 Android）**默认向所选实例提供账号、设备标识、处理器架构、系统与应用版本、连接状态、配置版本及分时段流量汇总。设备自定义名称、逐条连接的域名和线路、实时连接列表默认不发送到管理后台。1.8.0 之后的移动端还会发送设备类别（iPhone、iPad 等，仅 iOS）或厂商与产品型号（仅 Android），不含序列号或硬件唯一标识。

扫描设置二维码时，客户端在设备上识别二维码，摄像头画面不会发送给实例或项目维护者。

管理后台的连接记录不包含网页正文、消息内容或完整网址。实际网络流量按实例配置的规则直连或经代理节点转发。DNS 解析器和代理节点可能看到所请求的域名、目标地址、连接时间及未加密的内容。请只使用你信任的服务和节点。

## 存储、保留与删除

客户端在设备上保存登录会话、服务设置、已验证的配置及本地用量历史。登录凭据使用系统提供的安全存储机制保护。退出登录会清除客户端的会话令牌和缓存的服务配置，服务器上的历史记录由实例管理员管理。

标准服务端将记录保存在部署者指定的数据库中。连接样本和故障日志的保留期为 7 天。流量统计按时间逐步汇总，原始用量记录保留 24 小时，分钟统计保留 7 天，小时统计保留 90 天，按日汇总的用量没有默认到期时间。账号和设备记录可能在下线后继续保留。服务器所在地、访问权限、网络日志、备份及其保留期限由部署者决定。

如需查询、更正或删除账号、设备及使用记录，请联系提供账号或服务器地址的管理员。项目维护者无法代为访问或删除独立部署中的记录。

## 软件分发与联系

桌面版可在登录前自动检查和下载更新。配置自部署 Dingo Server 时，更新请求会经过该服务器，由它以代理方式获取官方 GitHub Release；未配置时，桌面版才直接访问 GitHub。GitHub 或你的自部署服务器可能处理 IP 地址、请求时间等网络信息。使用 TestFlight 时，Apple 会处理测试安装、使用、崩溃及反馈信息，并按其规则向开发者提供测试数据。开发者仅将这些信息用于测试和改进 Dingo。[GitHub 隐私声明](https://docs.github.com/zh/site-policy/privacy-policies/github-general-privacy-statement) · [TestFlight 与隐私](https://www.apple.com/legal/privacy/data/en/test-flight/)

有关本声明或软件行为的一般问题，请通过 GitHub Issues 联系项目维护者。请勿在公开帖子中附上账号、密码、设置链接、密钥或连接记录。[Dingo 项目主页](https://github.com/xvvnet/dingo) · [GitHub Issues](https://github.com/xvvnet/dingo/issues)

---

# Dingo Privacy Notice

Updated December 29, 2026 · [中文](#dingo-隐私声明)

Dingo is open-source, self-hosted VPN and proxy software with centralized management. It includes a client, a server and an admin dashboard. Anyone can deploy an instance and manage its users, nodes and routing rules.

**The Dingo project provides software. It does not offer a public VPN or proxy service or operate a central user account system.** Your account belongs to the instance you connect to. When you use your own instance, the client sends no separate copy of your account, device, usage or connection records to the project maintainers. The project has no central backend collecting user information across deployments. Project maintainers do not sell VPN user information, use it for advertising or disclose it to third parties for their own use.

## Who can see your information

Check the server address shown before signing in. Some builds include a default address, which you can change. If you self-host, you control the server. If someone gives you an account or setup link, that person or organization administers the instance. A project maintainer who also operates an instance has access in their capacity as its administrator.

| Feature | What your instance processes and why |
| --- | --- |
| Setup and sign-in | Automatic key discovery requests the server's public key without your email or password. At sign-in the server verifies your email and password. The standard server stores a password hash and the dashboard does not display passwords. |
| Devices and configuration | Administrators can see account email, device ID, sign-in and last-seen times, connection state, configuration revision and whether it was applied. Depending on platform and version, they may also see device name, model, OS version, architecture and app version. These details help identify devices, assign configurations and revoke access. |
| Usage and connections | Administrators can view bytes sent and received by account, device and time period. macOS and Windows clients share connection samples with the selected instance by default after sign-in. This also applies to iOS and Android versions after 1.7.0. Administrators can view sampled past connections and request active connections while the live view is open. Records may include domains, start and end times, byte counts, protocol, matched rules, routes, outbound nodes, status and connection latency. Domains can reveal browsing activity. |
| Fault logs | After sign-in, clients on every platform send structured records of Dingo's own faults to the selected instance by default: time, level, module, a fixed event code and reason category, and a count. They are used for troubleshooting. An administrator can enable debug-level events for one device for at most 10 minutes. When a client shares connection samples and one reports a failed or timed-out connection, the server also adds a fault record with the outcome, stage and reason category where reported, a count, the reported configuration revision and the ID of one matching sample, which administrators can use to open that sample. When the engine's own health checks show a node or proxy group as down, the client also records a warning with the node and group names from the configuration and a reason category. No extra checks are run for this. Apart from those names, these records contain no system logs, raw error text, credentials, configuration contents, domains or traffic. |

**The 1.7.0 mobile clients (iOS and Android)** share account and device identifiers, processor architecture, system and app versions, connection state, configuration revision and traffic totals by time period with your instance by default. By default, they do not send your custom device name, per-connection domains and routes, or live connection lists to the dashboard. Mobile clients after 1.8.0 also send the device class (such as iPhone or iPad, on iOS) or the manufacturer and product model (on Android), with no serial number or unique hardware identifier.

Setup QR codes are decoded on your device. Camera images are never sent to the instance or the project maintainers.

Dashboard connection records exclude page contents, messages and full URLs. Your traffic travels directly or through proxy nodes according to the instance's routing rules. DNS resolvers and proxy nodes may see requested domains, destination addresses, connection times and unencrypted content. Use only services and nodes you trust.

## Storage, retention and deletion

The client stores session information, service settings, verified configurations and local usage history on your device. The operating system's security mechanisms protect session credentials. Signing out clears the local session token and cached service configuration. The instance administrator manages records already stored on the server.

The standard server stores records in a database chosen by the operator. It retains connection samples and fault logs for 7 days. It progressively aggregates usage, keeping raw usage records for 24 hours, minute totals for 7 days and hourly totals for 90 days. Daily totals have no default expiry. Account and device records may remain after sign-out. The operator determines server location, access permissions, network logging, backups and their retention periods.

For access, corrections or deletion of account, device or usage records, contact the administrator who supplied your account or server address. Project maintainers cannot access or delete records in independently operated deployments on your behalf.

## Distribution and contact

Desktop builds may automatically check for and download updates before sign-in. When a self-hosted Dingo Server is configured, update requests go through that server, which relays the official GitHub Release. Without a configured server, desktop builds connect to GitHub directly. GitHub or your self-hosted server may process network information such as IP addresses and request times. When you use TestFlight, Apple processes installation, usage, crash and feedback information and shares test data with the developer under Apple's terms. The developer uses this information only to test and improve Dingo. [GitHub Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement) · [TestFlight & Privacy](https://www.apple.com/legal/privacy/data/en/test-flight/)

For general questions about this notice or the software, contact the project through GitHub Issues. Issues are public. Please keep account details, passwords, setup links, keys and connection records out of public posts. [Dingo project](https://github.com/xvvnet/dingo) · [GitHub Issues](https://github.com/xvvnet/dingo/issues)
