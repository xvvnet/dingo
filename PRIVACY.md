# Dingo 隐私声明

2026 年 12 月 22 日更新 · [English](#dingo-privacy-notice)

Dingo 是一套开源、可自行部署、集中管理的 VPN 与代理软件，包含客户端、服务端和管理后台。任何人都可以部署自己的实例，管理自己的用户、节点和路由规则。下一版本起，四端客户端（iOS、Android、macOS、Windows）默认登录安装包内置的托管实例；你可以更换为自建实例或其他服务。

**Dingo 开源项目提供软件。** 你的账号属于所连接的实例。客户端只向你选择或默认的实例发送数据，不会另行把副本发送给项目维护者。项目没有跨实例的统一账号系统，也没有集中收集各个实例用户信息的后台。项目维护者不会出售 VPN 用户信息、将其用于广告或向第三方披露以供其自行使用。

## 谁能看到你的信息

下一版本起，四端安装包会预填默认托管实例的地址；登录前请核对客户端显示的服务器地址，你也可以更换服务。自行部署时，你管理自己的服务器。使用他人提供的账号或设置链接时，对方管理该实例。默认托管实例的运营方以该实例管理员身份接收和处理信息。即使管理员同时也是项目维护者，其访问权限也来自所管理的实例。

| 功能 | 所选实例处理的信息和用途 |
| --- | --- |
| 接入与登录 | 自动获取服务公钥时，客户端先向该地址请求公钥，无需账号或密码。登录时，服务器用邮箱和密码验证身份。标准服务端保存密码哈希，管理后台不显示密码。 |
| 设备与配置管理 | 管理员可查看账号邮箱、设备标识、登录与最近在线时间、连接状态、配置版本及生效结果。依平台和版本，还可查看设备名称、机型、系统版本、架构及客户端版本，用于识别设备、分配配置和撤销访问。 |
| 用量与连接 | 管理员可按账号、设备和时段查看收发流量。下一版本起，四端客户端登录后默认向该实例提供历史连接样本，并在管理员打开实时视图时提供活跃连接（实时流向）。已发布的 1.7.0 桌面版也已默认提供连接样本；1.7.0 移动端的情况见下文。记录可能包含域名、起止时间、流量、协议、匹配规则、线路、出口、状态和建连耗时。域名可能反映你的浏览活动。 |

上述信息的接收方是所选实例的管理员及其授权人员，用于验证账号、管理设备与配置、统计用量和查看连接流向。默认托管实例的运营方作为该实例管理员接收这些信息。实际网络流量还会经过实例配置的 DNS 解析器和代理节点。

**下一版本（尚未发布）**：四端客户端默认登录托管实例后，实例管理员可查看账号、设备、配置、用量汇总、历史连接样本和实时流向。记录范围和用途与上表相同。

**已发布的 1.7.0 移动端（iOS、Android）**仍只向所选实例提供账号、设备标识、处理器架构、系统与应用版本、连接状态、配置版本及分时段流量汇总；设备自定义名称、逐条连接的域名和线路、实时连接列表默认不发送到管理后台。扫描设置二维码时，客户端在设备上识别二维码，摄像头画面不会发送给实例或项目维护者。

管理后台的连接记录不包含网页正文、消息内容或完整网址。实际网络流量按实例配置的规则直连或经代理节点转发。DNS 解析器和代理节点可能看到所请求的域名、目标地址、连接时间及未加密的内容。请只使用你信任的服务和节点。

## 存储、保留与删除

客户端在设备上保存登录会话、服务设置、已验证的配置及本地用量历史。登录凭据使用系统提供的安全存储机制保护。退出登录会清除客户端的会话令牌和缓存的服务配置，服务器上的历史记录由实例管理员管理。

标准服务端将记录保存在部署者指定的数据库中。连接样本的保留期为 7 天。流量统计按时间逐步汇总，原始用量记录保留 24 小时，分钟统计保留 7 天，小时统计保留 90 天，按日汇总的用量没有默认到期时间。账号和设备记录可能在下线后继续保留。服务器所在地、访问权限、网络日志、备份及其保留期限由部署者决定。

如需查询、更正或删除账号、设备及使用记录，请联系提供账号或服务器地址的管理员。项目维护者无法代为访问或删除独立部署中的记录。

## 软件分发与联系

桌面版可在登录前自动检查和下载更新。配置自部署 Dingo Server 时，更新请求会经过该服务器，由它以代理方式获取官方 GitHub Release；未配置时，桌面版才直接访问 GitHub。GitHub 或你的自部署服务器可能处理 IP 地址、请求时间等网络信息。使用 TestFlight 时，Apple 会处理测试安装、使用、崩溃及反馈信息，并按其规则向开发者提供测试数据。开发者仅将这些信息用于测试和改进 Dingo。[GitHub 隐私声明](https://docs.github.com/zh/site-policy/privacy-policies/github-general-privacy-statement) · [TestFlight 与隐私](https://www.apple.com/legal/privacy/data/en/test-flight/)

有关本声明或软件行为的一般问题，请通过 GitHub Issues 联系项目维护者。请勿在公开帖子中附上账号、密码、设置链接、密钥或连接记录。[Dingo 项目主页](https://github.com/xvvnet/dingo) · [GitHub Issues](https://github.com/xvvnet/dingo/issues)

---

# Dingo Privacy Notice

Updated December 22, 2026 · [中文](#dingo-隐私声明)

Dingo is open-source, self-hosted VPN and proxy software with centralized management. It includes a client, a server and an admin dashboard. Anyone can deploy an instance and manage its users, nodes and routing rules. Starting with the next version, the four clients (iOS, Android, macOS and Windows) sign in to the hosted instance built into the installer by default; you can switch to a self-hosted or other service.

**The Dingo project provides software.** Your account belongs to the instance you connect to. The client sends data only to the instance you choose or that is selected by default, and sends no separate copy to the project maintainers. The project has no account system shared across instances and no central backend collecting user information across deployments. Project maintainers do not sell VPN user information, use it for advertising or disclose it to third parties for their own use.

## Who can see your information

Starting with the next version, the installers for all four clients prefill the default hosted instance's address; check the server address shown before signing in, and you can change the service. If you self-host, you control the server. If someone gives you an account or setup link, that person or organization administers the instance. The operator of the default hosted instance receives and processes information as that instance's administrator. A project maintainer who also operates an instance has access in their capacity as its administrator.

| Feature | What your instance processes and why |
| --- | --- |
| Setup and sign-in | Automatic key discovery requests the server's public key without your email or password. At sign-in the server verifies your email and password. The standard server stores a password hash and the dashboard does not display passwords. |
| Devices and configuration | Administrators can see account email, device ID, sign-in and last-seen times, connection state, configuration revision and whether it was applied. Depending on platform and version, they may also see device name, model, OS version, architecture and app version. These details help identify devices, assign configurations and revoke access. |
| Usage and connections | Administrators can view bytes sent and received by account, device and time period. Starting with the next version, all four clients share historical connection samples with the instance by default after sign-in, and provide active connections (the live flow) while an administrator has the live view open. Released desktop 1.7.0 clients already share connection samples by default; see below for 1.7.0 mobile. Records may include domains, start and end times, byte counts, protocol, matched rules, routes, outbound nodes, status and connection latency. Domains can reveal browsing activity. |

The recipients of this information are the selected instance's administrators and authorized staff, who use it to verify accounts, manage devices and configurations, count usage and view connection flows. The operator of the default hosted instance receives it as that instance's administrator. Actual network traffic also passes through the instance's configured DNS resolvers and proxy nodes.

**Next version (not yet released):** after all four clients sign in to the hosted instance by default, its administrators can view accounts, devices, configurations, usage totals, historical connection samples and the live flow. The scope and purposes are the same as in the table above.

**Released 1.7.0 mobile (iOS and Android)** still shares only account and device identifiers, processor architecture, system and app versions, connection state, configuration revision and traffic totals by time period with your instance by default. By default, it does not send your custom device name, per-connection domains and routes, or live connection lists to the dashboard. Setup QR codes are decoded on your device. Camera images are never sent to the instance or the project maintainers.

Dashboard connection records exclude page contents, messages and full URLs. Your traffic travels directly or through proxy nodes according to the instance's routing rules. DNS resolvers and proxy nodes may see requested domains, destination addresses, connection times and unencrypted content. Use only services and nodes you trust.

## Storage, retention and deletion

The client stores session information, service settings, verified configurations and local usage history on your device. The operating system's security mechanisms protect session credentials. Signing out clears the local session token and cached service configuration. The instance administrator manages records already stored on the server.

The standard server stores records in a database chosen by the operator. It retains connection samples for 7 days. It progressively aggregates usage, keeping raw usage records for 24 hours, minute totals for 7 days and hourly totals for 90 days. Daily totals have no default expiry. Account and device records may remain after sign-out. The operator determines server location, access permissions, network logging, backups and their retention periods.

For access, corrections or deletion of account, device or usage records, contact the administrator who supplied your account or server address. Project maintainers cannot access or delete records in independently operated deployments on your behalf.

## Distribution and contact

Desktop builds may automatically check for and download updates before sign-in. When a self-hosted Dingo Server is configured, update requests go through that server, which relays the official GitHub Release. Without a configured server, desktop builds connect to GitHub directly. GitHub or your self-hosted server may process network information such as IP addresses and request times. When you use TestFlight, Apple processes installation, usage, crash and feedback information and shares test data with the developer under Apple's terms. The developer uses this information only to test and improve Dingo. [GitHub Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement) · [TestFlight & Privacy](https://www.apple.com/legal/privacy/data/en/test-flight/)

For general questions about this notice or the software, contact the project through GitHub Issues. Issues are public. Please keep account details, passwords, setup links, keys and connection records out of public posts. [Dingo project](https://github.com/xvvnet/dingo) · [GitHub Issues](https://github.com/xvvnet/dingo/issues)
