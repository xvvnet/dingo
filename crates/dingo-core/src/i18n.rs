//! Display-boundary error localization for `dingo-core` / `dingo-native` (English and Simplified Chinese).
//!
//! Internal state (`ServiceState.last_error`, `HostResponse.error`), logs, configurations,
//! domains, node names, protocol keys, and signatures remain strictly untouched in canonical
//! form. Only user-facing errors are translated right before returning to the caller, so
//! switching locales immediately re-renders any active error without data loss or mutation.

use serde::Deserialize;

/// Supported UI error locales for `Dingo.request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    En,
    Zh,
}

impl Locale {
    /// Parse a locale tag (e.g. `"zh"`, `"zh-CN"`, `"zh-Hans"`, `"en"`).
    /// Unknown or empty tags fall back to English for backwards compatibility.
    pub fn parse(tag: &str) -> Self {
        let normalized = tag.trim().to_ascii_lowercase();
        if normalized == "zh" || normalized.starts_with("zh-") || normalized.starts_with("zh_") {
            Self::Zh
        } else {
            Self::En
        }
    }

    /// Extract the optional top-level `locale` string from a `Dingo.request` JSON payload
    /// without failing if other fields are missing or invalid.
    pub fn from_request_json(raw: &str) -> Self {
        #[derive(Deserialize)]
        struct Envelope {
            #[serde(default)]
            locale: Option<serde_json::Value>,
        }
        serde_json::from_str::<Envelope>(raw)
            .ok()
            .and_then(|env| env.locale)
            .and_then(|val| val.as_str().map(Self::parse))
            .unwrap_or(Self::En)
    }
}

const MAX_RECURSION_DEPTH: u8 = 4;

/// Localize a user-facing error message for `locale`.
///
/// English (`Locale::En`) returns the original string verbatim.
/// Unrecognized messages are returned verbatim without modification.
pub fn localize_error(message: &str, locale: Locale) -> String {
    match locale {
        Locale::En => message.to_owned(),
        Locale::Zh => localize_zh(message, 0),
    }
}

fn localize_zh(message: &str, depth: u8) -> String {
    if depth >= MAX_RECURSION_DEPTH {
        return message.to_owned();
    }

    if let Some(exact) = match_exact_zh(message) {
        return exact.to_owned();
    }

    if let Some(structured) = match_structured_zh(message, depth + 1) {
        return structured;
    }

    message.to_owned()
}

fn match_exact_zh(msg: &str) -> Option<&'static str> {
    Some(match msg {
        // lib.rs / types.rs / service.rs
        "Dingo background worker task terminated unexpectedly." => {
            "Dingo 后台工作任务意外终止。"
        }
        "Failed to serialize Dingo snapshot." => "序列化 Dingo 状态快照失败。",
        "Dingo internal operation lock failed." => "Dingo 内部操作锁异常。",
        "Dingo internal state lock failed." => "Dingo 内部状态锁异常。",
        "Dingo operator endpoint is not configured." => "尚未配置 Dingo 服务地址。",
        "Configuration expired and could not be renewed. Tunnel disconnected." => {
            "配置已过期且无法续期，隧道已断开。"
        }
        "Please enter both email and password." => "请输入邮箱和密码。",
        "Failed to read local Dingo state." => "读取本地 Dingo 状态失败。",
        "Invalid email or password." => "邮箱或密码错误。",
        "Failed to read stored Dingo credentials." => "读取本地保存的 Dingo 凭据失败。",
        "Please sign in before connecting." => "请先登录后再连接。",
        "Please sign in before syncing configuration." => "请先登录后再同步配置。",
        "Please sign in before enabling usage reporting." => "请先登录后再开启用量上报。",
        "Please sign in before enabling connection diagnostics." => "请先登录后再开启连接诊断。",
        "Stale session. Tunnel control state changed." => "会话已更新，请重试。",
        "Session expired or was revoked. Tunnel disconnected; please sign in again." => {
            "登录会话已过期或被吊销，隧道已断开，请重新登录。"
        }
        "Please sign in first." => "请先登录。",
        "Configuration reload failed." => "配置重载失败。",
        "Configuration reload failed" => "配置重载失败。",

        // discovery / scanSetupLink / iOS
        "QR scanner unavailable." => "二维码扫描不可用。",
        "Service discovery endpoint returned an unexpected redirect." => {
            "服务发现接口返回了意外的重定向。"
        }
        "Server URL must be a string." => "服务器地址必须是字符串。",
        "iOS host bridge returned a null response." => "iOS 主机桥接返回空响应。",
        "Android VPN host bridge is not initialized." => "Android VPN 主机桥接尚未初始化。",
        "Android Keystore backend is not initialized." => "Android Keystore 凭据存储尚未初始化。",
        "VPN permission was not granted; the connection was cancelled." => {
            "未授予 VPN 权限，连接已取消。"
        }
        "VPN connection was revoked by the system." => "VPN 连接已被系统撤销。",
        "Failed to establish Android VPN tunnel interface." => "无法建立 Android VPN 隧道接口。",
        "Failed to create Android VPN home directory." => "无法创建 Android VPN 工作目录。",
        "Android updates are not supported on this platform." => "当前平台不支持 Android 更新。",
        "Android background service returned an empty response." => "Android 后台服务返回空响应。",
        "Android background service returned invalid JSON response." => {
            "Android 后台服务返回无效的 JSON 响应。"
        }

        // config.rs
        "Operator service is not configured (missing DINGO_API_URL and DINGO_CONFIG_KEY)." => {
            "尚未配置服务（缺少 DINGO_API_URL 和 DINGO_CONFIG_KEY）。"
        }
        "Operator endpoint is missing (DINGO_API_URL is unset while DINGO_CONFIG_KEY is set)." => {
            "缺少服务地址（已设置 DINGO_CONFIG_KEY，但未设置 DINGO_API_URL）。"
        }
        "Operator signing key is missing (DINGO_CONFIG_KEY is unset while DINGO_API_URL is set)." => {
            "缺少配置签名公钥（已设置 DINGO_API_URL，但未设置 DINGO_CONFIG_KEY）。"
        }
        "DINGO_API_URL cannot be empty." => "DINGO_API_URL 不能为空。",
        "DINGO_API_URL must not end with a trailing slash." => "DINGO_API_URL 不能以斜杠结尾。",
        "DINGO_API_URL must not contain credentials." => "DINGO_API_URL 不能包含凭据信息。",
        "DINGO_API_URL must not contain query parameters or fragments." => {
            "DINGO_API_URL 不能包含查询参数或片段。"
        }
        "DINGO_API_URL must specify a host." => "DINGO_API_URL 必须指定主机名。",
        "DINGO_API_URL must use HTTPS (plain HTTP is only allowed for loopback addresses)." => {
            "DINGO_API_URL 必须使用 HTTPS（仅回环地址允许使用 HTTP）。"
        }
        "DINGO_CONFIG_KEY is not valid standard base64." => {
            "DINGO_CONFIG_KEY 不是有效的标准 Base64 编码。"
        }
        "DINGO_CONFIG_KEY must decode to exactly 32 raw bytes." => {
            "DINGO_CONFIG_KEY 解码后必须为 32 字节。"
        }
        "DINGO_CONFIG_KEY is not a valid Ed25519 public key." => {
            "DINGO_CONFIG_KEY 不是有效的 Ed25519 公钥。"
        }
        "Configured Ed25519 public key is invalid." => "配置的 Ed25519 公钥无效。",
        "Configuration signature is not valid standard base64." => {
            "配置签名不是有效的标准 Base64 编码。"
        }
        "Configuration signature must decode to 64 bytes." => "配置签名解码后必须为 64 字节。",
        "Configuration signature verification failed." => "配置签名验证失败。",
        "Configuration revision must be a positive integer." => "配置版本号必须为正整数。",
        "Configuration expiration timestamp is invalid." => "配置过期时间戳无效。",
        "Configuration has already expired." => "配置已过期。",
        "Configuration is bound to a different device." => "配置绑定到其他设备。",
        "Configuration payload is empty." => "配置内容为空。",
        "Configuration payload exceeds the maximum allowed size." => "配置内容超过允许的最大大小。",
        "Cached configuration revision is invalid." => "缓存配置的版本号无效。",
        "Cached configuration does not match this device." => "缓存配置与当前设备不匹配。",
        "Cached configuration has expired." => "缓存配置已过期。",
        "Cached configuration payload is invalid." => "缓存配置内容无效。",

        // api.rs and common server error bodies
        "Unauthorized" | "unauthorized" => "未授权。",
        "Profile or endpoint not found." => "未找到配置或接口。",
        "Server returned incomplete login credentials." => "服务器返回的登录凭据不完整。",
        "invalid credentials" => "邮箱或密码错误",
        "password cannot be empty" => "密码不能为空",
        "profile not configured for account" => "当前账号尚未配置档案",
        "missing authorization header" => "缺少认证请求头",
        "invalid authorization header" => "认证请求头无效",
        "invalid bearer token" => "Bearer 令牌无效",
        "server busy, please try again later" => "服务器繁忙，请稍后再试",
        "too many login attempts, please try again later" => "登录尝试过于频繁，请稍后再试",
        "internal server error" => "服务器内部错误",
        "invalid email address" | "invalid input: invalid email address" => "邮箱地址无效",
        "email must contain '@'" | "invalid input: email must contain '@'" => "邮箱地址必须包含 '@'",
        "deviceId must be 1..=128 characters"
        | "invalid input: deviceId must be 1..=128 characters" => "deviceId 长度必须为 1..=128 个字符",
        "deviceId contains disallowed characters"
        | "invalid input: deviceId contains disallowed characters" => "deviceId 包含不允许的字符",

        // storage.rs
        "Stored device token in Keychain is not valid UTF-8." => {
            "钥匙串中保存的设备令牌不是有效的 UTF-8。"
        }
        "Stored device token is not valid UTF-8." => "保存的设备令牌不是有效的 UTF-8。",
        "Stored secret is too large to encrypt with Windows DPAPI." => {
            "待保存的凭据过大，无法使用 Windows DPAPI 加密。"
        }
        "Stored secret must be a regular file." => "保存的凭据必须是普通文件。",
        "Stored secret exceeds the maximum allowed size." => "保存的凭据超过允许的最大大小。",
        "State store lock poisoned." => "状态存储锁异常。",
        "State store hours lock poisoned." => "流量统计存储锁异常。",
        "Secret store lock poisoned." => "凭据存储锁异常。",
        "Invalid UTF-8 token in memory store." => "内存存储中的令牌不是有效的 UTF-8。",

        // host.rs
        "Host bridge request contained an unexpected NUL byte." => {
            "主机桥接请求包含意外的 NUL 字节。"
        }
        "macOS host bridge returned a null response." => "macOS 主机桥接返回空响应。",
        "Dingo Network Extension tunnel is only supported on macOS." => {
            "Dingo 网络扩展隧道仅支持 macOS。"
        }
        "Dingo tunnel is only supported on macOS and Windows." => {
            "Dingo 隧道仅支持 macOS 和 Windows。"
        }
        "Dingo background service is not installed. Please install or repair Dingo." => {
            "尚未安装 Dingo 后台服务，请重新安装或修复 Dingo。"
        }
        "Dingo background service is not running. Please start DingoService and try again." => {
            "Dingo 后台服务未运行，请启动 DingoService 后重试。"
        }
        "Access denied while connecting to the Dingo background service." => {
            "连接 Dingo 后台服务时被拒绝访问。"
        }
        "Refused to connect to the Dingo background service: server process verification failed." => {
            "已拒绝连接 Dingo 后台服务：服务进程身份校验失败。"
        }
        "Timed out waiting for the Dingo background service to accept the connection." => {
            "等待 Dingo 后台服务接受连接超时。"
        }
        "Timed out communicating with the Dingo background service." => {
            "与 Dingo 后台服务通信超时。"
        }
        "Host bridge request exceeds the maximum allowed message size." => {
            "主机桥接请求超过允许的最大消息大小。"
        }
        "Dingo background service returned an empty response." => {
            "Dingo 后台服务返回空响应。"
        }
        "Dingo background service returned an oversized response." => {
            "Dingo 后台服务返回了过大的响应。"
        }
        "Connection to the Dingo background service closed unexpectedly." => {
            "与 Dingo 后台服务的连接意外中断。"
        }
        "Dingo background service returned a non-UTF-8 response." => {
            "Dingo 后台服务返回了非 UTF-8 响应。"
        }

        // platform/macos/DingoHost.m (system extension)
        "System extension activation failed" | "System extension activation failed." => {
            "系统扩展激活失败。"
        }
        "Dingo must be moved to /Applications before activating the network extension." => {
            "激活网络扩展前，必须将 Dingo 移至 /Applications 目录。"
        }
        "App is missing the macOS System Extension entitlement (sign with Developer ID and provisioning profile)." => {
            "应用缺少 macOS 系统扩展权限（需使用 Developer ID 与描述文件签名）。"
        }
        "Embedded Dingo network extension was not found inside the application bundle." => {
            "应用包内未找到内置的 Dingo 网络扩展。"
        }
        "Embedded network extension is missing its bundle identifier." => {
            "内置网络扩展缺少 Bundle Identifier。"
        }
        "Duplicate network extension bundle identifier detected." => {
            "检测到重复的网络扩展 Bundle Identifier。"
        }
        "Unknown system extension category in bundle Info.plist." => {
            "应用包 Info.plist 中的系统扩展类别未知。"
        }
        "Network extension code signature is invalid." => "网络扩展的代码签名无效。",
        "Network extension failed macOS validation." => "网络扩展未通过 macOS 验证。",
        "Network extension activation is forbidden by macOS system policy." => {
            "macOS 系统策略禁止激活该网络扩展。"
        }
        "System extension activation was cancelled." => "已取消激活系统扩展。",
        "System extension activation was superseded by a newer request." => {
            "系统扩展激活请求已被更新的请求替代。"
        }
        "Administrator authorization is required to activate the network extension." => {
            "激活网络扩展需要管理员授权。"
        }
        "Timed out waiting for macOS System Extension activation." => {
            "等待 macOS 系统扩展激活超时。"
        }
        "System extension approval required: open System Settings -> General -> Login Items & Extensions (or Privacy & Security) to allow Dingo, then retry connecting." => {
            "需要批准系统扩展：请打开“系统设置” -> “通用” -> “登录项与扩展”（或“隐私与安全性”）允许 Dingo，然后重新连接。"
        }
        "System extension approval required in System Settings." => {
            "请在系统设置中批准系统扩展。"
        }
        "System extension update requires restarting your Mac before connecting." => {
            "系统扩展已更新，请重启 Mac 后再连接。"
        }
        "System extension update requires restarting your Mac." => {
            "系统扩展更新需要重启 Mac。"
        }
        "System extension update will complete after restarting your Mac." => {
            "系统扩展更新将在重启 Mac 后完成。"
        }
        "System extension requires user action." => "系统扩展需要用户操作。",

        // platform/macos/DingoHost.m (VPN / IPC / validation)
        "Timed out loading VPN preferences from macOS." => "从 macOS 读取 VPN 偏好设置超时。",
        "Timed out waiting to save VPN configuration (check macOS permission dialog)." => {
            "等待保存 VPN 配置超时（请检查 macOS 权限弹窗）。"
        }
        "Timed out reloading VPN configuration after save." => "保存后重新加载 VPN 配置超时。",
        "Failed to encode provider IPC message" => "编码扩展 IPC 消息失败。",
        "Failed to send IPC message to tunnel extension" => "向隧道扩展发送 IPC 消息失败。",
        "Timed out waiting for tunnel extension response" => "等待隧道扩展响应超时。",
        "Empty response from tunnel extension" => "隧道扩展返回空响应。",
        "Malformed JSON response from tunnel extension" => "隧道扩展返回了格式错误的 JSON 响应。",
        "VPN tunnel failed to start (check system extension status and configuration)." => {
            "VPN 隧道启动失败（请检查系统扩展状态和配置）。"
        }
        "VPN configuration has expired." => "VPN 配置已过期。",
        "Cannot reload: VPN tunnel is not configured or connected." => {
            "无法重载：VPN 隧道尚未配置或未连接。"
        }
        "Cannot reload: VPN tunnel is not connected." => "无法重载：VPN 隧道未连接。",
        "Empty request JSON" => "请求 JSON 为空。",
        "Request JSON pointer is NULL" => "请求 JSON 指针为空。",
        "Request is not valid UTF-8" => "请求不是有效的 UTF-8。",
        "UTF-8 encoding failed" => "UTF-8 编码失败。",
        "Missing or invalid 'action' field" => "缺少或无效的 'action' 字段。",
        "dingo_host_request must be called on a background worker thread, not the main thread" => {
            "dingo_host_request 必须在后台工作线程调用，不能在主线程调用。"
        }
        "Configuration YAML size is invalid" => "配置 YAML 大小无效。",
        "'status' field 'diagnostics' must be a boolean" => "'status' 的 'diagnostics' 字段必须为布尔值。",
        "'status' field 'revision' must be a non-negative integer" => {
            "'status' 的 'revision' 字段必须为非负整数。"
        }
        "'status' field 'expiresAt' must be a positive integer" => {
            "'status' 的 'expiresAt' 字段必须为正整数。"
        }

        // platform/macos/TunnelExtension common messages
        "No Dingo configuration supplied. Please connect from the Dingo app." => {
            "未提供 Dingo 配置，请从 Dingo 应用发起连接。"
        }
        "VPN configuration has expired. Please reconnect to renew."
        | "VPN configuration expired. Please reconnect to renew." => {
            "VPN 配置已过期，请重新连接以续期。"
        }
        "Engine start failed" => "引擎启动失败。",
        "Reload failed" => "重载失败。",
        "Tunnel engine error" => "隧道引擎错误。",
        "Tunnel engine is not running" => "隧道引擎未运行。",
        "Configuration validation failed" => "配置校验失败。",
        "Reload restart failed; previous configuration restored" => {
            "重载重启失败，已恢复之前的配置。"
        }
        "Reload restart and rollback failed" => "重载重启失败，且回滚失败。",
        "Configuration YAML is empty" => "配置 YAML 为空。",
        "Configuration YAML is not valid UTF-8" => "配置 YAML 不是有效的 UTF-8。",
        "Configuration YAML length out of bounds" => "配置 YAML 长度超出范围。",
        "Failed to encode configuration as UTF-8" => "将配置编码为 UTF-8 失败。",
        "Out of memory patching configuration YAML" => "修补配置 YAML 时内存不足。",
        "Patched configuration YAML is empty or invalid UTF-8" => {
            "修补后的配置 YAML 为空或不是有效的 UTF-8。"
        }
        "Patched config violates loopback-only policy (allow-lan is not false)" => {
            "修补后的配置违反仅限回环策略（allow-lan 不为 false）。"
        }
        "Patched config violates loopback-only bind-address" => {
            "修补后的配置违反仅限回环 bind-address 策略。"
        }
        "Patched config external-controller is not loopback-only" => {
            "修补后的配置中 external-controller 未限制为仅回环访问。"
        }
        "Patched config DNS listener is not loopback-only" => {
            "修补后的配置中 DNS 监听未限制为仅回环访问。"
        }
        "Patched config missing required Fake-IP or loopback-only listener hardening" => {
            "修补后的配置缺少必需的 Fake-IP 或仅回环监听加固项。"
        }
        "meow engine start failed" => "meow 引擎启动失败。",
        "tun2socks start failed" => "tun2socks 启动失败。",
        "hot reload returned error" => "热重载返回错误。",
        "read/write failed" => "读写失败",

        _ => return None,
    })
}

fn match_structured_zh(msg: &str, depth: u8) -> Option<String> {
    if let Some(inner) = msg
        .strip_prefix("Configuration expired and could not be renewed (")
        .and_then(|s| s.strip_suffix("). Tunnel disconnected."))
    {
        return Some(format!(
            "配置已过期且无法续期（{}），隧道已断开。",
            localize_zh(inner, depth)
        ));
    }
    if let Some(inner) = msg.strip_prefix("Failed to save credentials securely: ") {
        return Some(format!("安全保存凭据失败：{}", localize_zh(inner, depth)));
    }
    if let Some(inner) =
        msg.strip_prefix("Cached configuration has expired and server is unreachable: ")
    {
        return Some(format!(
            "缓存配置已过期且无法连接服务器：{}",
            localize_zh(inner, depth)
        ));
    }
    if let Some(inner) =
        msg.strip_prefix("Signed out locally, but server revocation could not be confirmed: ")
    {
        return Some(format!(
            "已在本地退出登录，但无法确认服务器已吊销会话：{}",
            localize_zh(inner, depth)
        ));
    }
    if let Some(detail) = msg.strip_prefix("Invalid request payload: ") {
        return Some(format!("请求参数无效：{detail}"));
    }

    if let Some(detail) = msg.strip_prefix("DINGO_API_URL is not a valid URL: ") {
        return Some(format!("DINGO_API_URL 不是有效的 URL：{detail}"));
    }
    if let Some(scheme) = msg
        .strip_prefix("DINGO_API_URL scheme '")
        .and_then(|s| s.strip_suffix("' is unsupported; use https."))
    {
        return Some(format!(
            "DINGO_API_URL 不支持协议 '{scheme}'，请使用 https。"
        ));
    }
    if let Some((rev, min_rev)) = split_revision_rollback(
        msg,
        "Configuration revision ",
        " is older than the last accepted revision ",
    ) {
        return Some(format!(
            "配置版本 {rev} 低于上次接受的版本 {min_rev}。"
        ));
    }
    if let Some((rev, min_rev)) = split_revision_rollback(
        msg,
        "Cached configuration revision ",
        " is older than the last accepted revision ",
    ) {
        return Some(format!(
            "缓存配置版本 {rev} 低于上次接受的版本 {min_rev}。"
        ));
    }

    if let Some(status) = msg
        .strip_prefix("Server rejected request (HTTP ")
        .and_then(|s| s.strip_suffix(")."))
        && is_http_status(status)
    {
        return Some(format!("服务器拒绝了请求（HTTP {status}）。"));
    }
    if let Some(status) = msg
        .strip_prefix("Server error (HTTP ")
        .and_then(|s| s.strip_suffix(")."))
        && is_http_status(status)
    {
        return Some(format!("服务器错误（HTTP {status}）。"));
    }
    if let Some((inner, status)) = split_trailing_http_status(msg) {
        if let Some(inner_status) = inner
            .strip_prefix("Server error (HTTP ")
            .and_then(|s| s.strip_suffix(")."))
            && inner_status == status
        {
            return Some(format!("服务器错误（HTTP {status}）。"));
        }
        return Some(format!("{}（HTTP {status}）", localize_zh(inner, depth)));
    }
    if let Some(detail) = msg.strip_prefix("Failed to read server response: ") {
        return Some(format!("读取服务器响应失败：{detail}"));
    }
    if let Some(detail) = msg.strip_prefix("Invalid JSON response from server: ") {
        return Some(format!("服务器返回的 JSON 响应无效：{detail}"));
    }
    if let Some(detail) = msg.strip_prefix("Invalid service discovery response from server: ") {
        return Some(format!("服务器返回的服务发现响应无效：{detail}"));
    }
    if let Some(detail) = msg.strip_prefix("Unable to reach Dingo server: ") {
        return Some(format!("无法连接 Dingo 服务器：{detail}"));
    }
    if let Some(detail) = msg.strip_prefix("Failed to serialize diagnostics batch: ") {
        return Some(format!("序列化诊断数据批次失败：{detail}"));
    }

    if let Some(detail) = msg.strip_prefix("Failed to serialize host bridge request: ") {
        return Some(format!("序列化主机桥接请求失败：{detail}"));
    }
    if let Some(detail) = msg.strip_prefix("macOS host bridge returned invalid JSON response: ") {
        return Some(format!("macOS 主机桥接返回了无效的 JSON 响应：{detail}"));
    }
    if let Some(detail) = msg.strip_prefix("iOS host bridge returned invalid JSON response: ") {
        return Some(format!("iOS 主机桥接返回了无效的 JSON 响应：{detail}"));
    }
    if let Some(detail) =
        msg.strip_prefix("Dingo background service returned invalid JSON response: ")
    {
        return Some(format!("Dingo 后台服务返回了无效的 JSON 响应：{detail}"));
    }
    for (en_prefix, zh_prefix) in [
        (
            "Failed to query the Dingo background service status (error ",
            "查询 Dingo 后台服务状态失败（错误 ",
        ),
        (
            "Failed to connect to the Dingo background service (error ",
            "连接 Dingo 后台服务失败（错误 ",
        ),
        (
            "Failed to verify the Dingo background service process (error ",
            "校验 Dingo 后台服务进程失败（错误 ",
        ),
        (
            "Failed to communicate with the Dingo background service (error ",
            "与 Dingo 后台服务通信失败（错误 ",
        ),
    ] {
        if let Some(rest) = msg.strip_prefix(en_prefix)
            && let Some((code, detail)) = rest.split_once("): ")
        {
            return Some(format!("{zh_prefix}{code}）：{detail}"));
        }
    }

    if let Some(ext_id) = msg
        .strip_prefix("System extension '")
        .and_then(|s| {
            s.strip_suffix(
                ".systemextension' is not embedded in this app bundle. Package with scripts/package-macos.sh and run from /Applications.",
            )
        })
    {
        return Some(format!(
            "应用包内未嵌入系统扩展 '{ext_id}.systemextension'。请使用 scripts/package-macos.sh 打包并从 /Applications 运行。"
        ));
    }
    if let Some(rest) = msg.strip_prefix("System extension error (") {
        if let Some((code_part, desc)) = rest.split_once("): ") {
            return Some(format!(
                "系统扩展错误（{code_part}）：{}",
                localize_zh(desc, depth)
            ));
        }
        if let Some(code_part) = rest.strip_suffix(')') {
            return Some(format!("系统扩展错误（{code_part}）"));
        }
    }
    if let Some(code_part) = msg
        .strip_prefix("Tunnel disconnected (")
        .and_then(|s| s.strip_suffix(')'))
    {
        return Some(format!("隧道已断开（{code_part}）"));
    }
    if let Some(detail) = msg.strip_prefix("Invalid request JSON: ") {
        return Some(format!("无效的请求 JSON：{detail}"));
    }
    if let Some(action) = msg
        .strip_prefix("Unknown action '")
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(format!("未知操作 '{action}'。"));
    }
    if let Some(localized_ne) = match_ne_error_zh(msg, depth) {
        return Some(localized_ne);
    }
    if let Some(localized_action) = match_host_action_field_error_zh(msg) {
        return Some(localized_action);
    }

    for (en_prefix, zh_prefix) in [
        ("Keychain read failed (OSStatus ", "读取钥匙串失败（OSStatus "),
        ("Keychain write failed (OSStatus ", "写入钥匙串失败（OSStatus "),
        ("Keychain delete failed (OSStatus ", "删除钥匙串失败（OSStatus "),
        (
            "Failed to protect secret with Windows DPAPI (error ",
            "使用 Windows DPAPI 加密凭据失败（错误 ",
        ),
        (
            "Failed to decrypt secret with Windows DPAPI (error ",
            "使用 Windows DPAPI 解密凭据失败（错误 ",
        ),
    ] {
        if let Some(rest) = msg.strip_prefix(en_prefix)
            && let Some((code, detail)) = rest.split_once("): ")
        {
            return Some(format!("{zh_prefix}{code}）：{detail}"));
        }
    }
    for (en_prefix, zh_prefix) in [
        ("Failed to read local state: ", "读取本地状态失败："),
        ("Failed to parse local state: ", "解析本地状态失败："),
        ("Failed to serialize local state: ", "序列化本地状态失败："),
        ("Failed to read hourly traffic history: ", "读取每小时流量历史失败："),
        ("Failed to parse hourly traffic history: ", "解析每小时流量历史失败："),
        ("Failed to serialize hourly traffic history: ", "序列化每小时流量历史失败："),
        (
            "Failed to parse cached configuration from Keychain: ",
            "从钥匙串解析缓存配置失败：",
        ),
        (
            "Failed to read cached configuration file: ",
            "读取缓存配置文件失败：",
        ),
        ("Failed to parse cached configuration: ", "解析缓存配置失败："),
        (
            "Failed to serialize verified configuration: ",
            "序列化已验证的配置失败：",
        ),
        ("Failed to read token file: ", "读取令牌文件失败："),
        ("Failed to inspect stored secret: ", "检查保存的凭据失败："),
        ("Failed to read stored secret: ", "读取保存的凭据失败："),
        (
            "Failed to parse cached configuration from secure storage: ",
            "从安全存储解析缓存配置失败：",
        ),
        ("Failed to read config file: ", "读取配置文件失败："),
        ("Failed to parse cached config: ", "解析缓存配置失败："),
        ("Invalid cached config in memory store: ", "内存存储中的缓存配置无效："),
        ("Failed to serialize config: ", "序列化配置失败："),
        ("Failed to create temporary file: ", "创建临时文件失败："),
        ("Failed to write file: ", "写入文件失败："),
        ("Failed to persist file: ", "持久化文件失败："),
    ] {
        if let Some(detail) = msg.strip_prefix(en_prefix) {
            return Some(format!("{zh_prefix}{detail}"));
        }
    }
    if let Some(rest) = msg.strip_prefix("Failed to create directory ")
        && let Some((path, detail)) = rest.split_once(": ")
    {
        return Some(format!("创建目录 {path} 失败：{detail}"));
    }
    if let Some(rest) = msg.strip_prefix("Failed to remove ")
        && let Some((path, detail)) = rest.split_once(": ")
    {
        return Some(format!("删除 {path} 失败：{detail}"));
    }

    for (en_prefix, zh_prefix) in [
        ("Failed to create config file (", "创建配置文件失败（"),
        ("Failed to write config file (", "写入配置文件失败（"),
        ("Failed to close config file (", "关闭配置文件失败（"),
        ("Failed to commit config file (", "提交配置文件失败（"),
    ] {
        if let Some(detail) = msg.strip_prefix(en_prefix).and_then(|s| s.strip_suffix(')')) {
            return Some(format!("{zh_prefix}{detail}）"));
        }
    }

    None
}

fn match_ne_error_zh(msg: &str, depth: u8) -> Option<String> {
    const CONTEXTS: &[(&str, &str)] = &[
        ("Failed to read VPN status", "读取 VPN 状态失败"),
        (
            "Failed to load VPN configuration for disconnect",
            "断开连接前加载 VPN 配置失败",
        ),
        (
            "Failed to load VPN configuration for reload",
            "重载前加载 VPN 配置失败",
        ),
        ("Failed to load VPN configuration", "加载 VPN 配置失败"),
        ("Failed to save VPN configuration", "保存 VPN 配置失败"),
        ("Failed to start VPN tunnel", "启动 VPN 隧道失败"),
        ("Reload IPC failed", "重载 IPC 失败"),
    ];

    for &(en_ctx, zh_ctx) in CONTEXTS {
        let Some(rest) = msg.strip_prefix(en_ctx) else {
            continue;
        };
        if rest == " failed" {
            return Some(format!("{zh_ctx}。"));
        }
        if let Some(code_part) = rest.strip_prefix(" (").and_then(|s| s.strip_suffix(')')) {
            return Some(format!("{zh_ctx}（{code_part}）"));
        }
        if let Some(reason) = rest.strip_prefix(": ") {
            let zh_reason = match reason {
                "VPN configuration is invalid" => "VPN 配置无效".to_owned(),
                "VPN configuration is disabled" => "VPN 配置已禁用".to_owned(),
                "VPN connection failed" => "VPN 连接失败".to_owned(),
                "VPN configuration is stale" => "VPN 配置已过时".to_owned(),
                _ => {
                    if let Some(detail) = reason
                        .strip_prefix("VPN configuration permission denied or unavailable (")
                        .and_then(|s| s.strip_suffix(')'))
                    {
                        format!(
                            "VPN 配置权限被拒绝或不可用（{}）",
                            localize_zh(detail, depth)
                        )
                    } else {
                        localize_zh(reason, depth)
                    }
                }
            };
            return Some(format!("{zh_ctx}：{zh_reason}"));
        }
    }
    None
}

fn match_host_action_field_error_zh(msg: &str) -> Option<String> {
    let rest = msg.strip_prefix('\'')?;
    let (action, tail) = rest.split_once('\'')?;
    let suffix = match tail {
        " requires a non-empty string 'yaml' field" => "需要非空字符串字段 'yaml'。",
        " requires a positive integer 'revision' field" => "需要正整数字段 'revision'。",
        " field 'diagnostics' must be a boolean" => "的 'diagnostics' 字段必须为布尔值。",
        " field 'expiresAt' must be a positive integer" => "的 'expiresAt' 字段必须为正整数。",
        _ => return None,
    };
    Some(format!("操作 '{action}' {suffix}"))
}

fn split_revision_rollback<'a>(
    msg: &'a str,
    prefix: &str,
    mid: &str,
) -> Option<(&'a str, &'a str)> {
    let rest = msg.strip_prefix(prefix)?.strip_suffix('.')?;
    let (rev, min_rev) = rest.split_once(mid)?;
    if !rev.is_empty()
        && rev.bytes().all(|b| b.is_ascii_digit())
        && !min_rev.is_empty()
        && min_rev.bytes().all(|b| b.is_ascii_digit())
    {
        Some((rev, min_rev))
    } else {
        None
    }
}

fn split_trailing_http_status(msg: &str) -> Option<(&str, &str)> {
    let without_paren = msg.strip_suffix(')')?;
    let (inner, status) = without_paren.rsplit_once(" (HTTP ")?;
    if !inner.is_empty() && is_http_status(status) {
        Some((inner, status))
    } else {
        None
    }
}

fn is_http_status(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_parsing_defaults_to_english_and_accepts_zh_tags() {
        assert_eq!(Locale::parse("en"), Locale::En);
        assert_eq!(Locale::parse("en-US"), Locale::En);
        assert_eq!(Locale::parse(""), Locale::En);
        assert_eq!(Locale::parse("fr"), Locale::En);
        assert_eq!(Locale::parse("zh"), Locale::Zh);
        assert_eq!(Locale::parse("zh-CN"), Locale::Zh);
        assert_eq!(Locale::parse("ZH-Hans"), Locale::Zh);
        assert_eq!(Locale::parse("zh_TW"), Locale::Zh);
    }

    #[test]
    fn locale_extracted_even_when_other_fields_invalid() {
        assert_eq!(
            Locale::from_request_json(r#"{"action":"login","locale":"zh"}"#),
            Locale::Zh
        );
        assert_eq!(
            Locale::from_request_json(r#"{"action":"status"}"#),
            Locale::En
        );
        assert_eq!(
            Locale::from_request_json(r#"{"action":"status","locale":123}"#),
            Locale::En
        );
        assert_eq!(Locale::from_request_json("not json"), Locale::En);
    }

    #[test]
    fn english_is_verbatim_and_unknown_zh_is_preserved() {
        let raw = "Invalid email or password.";
        assert_eq!(localize_error(raw, Locale::En), raw);
        let unknown = "Custom opaque error from node-jp.example.com";
        assert_eq!(localize_error(unknown, Locale::Zh), unknown);
    }

    #[test]
    fn host_and_compound_errors_localize_preserving_parameters() {
        assert_eq!(
            localize_error(
                "Failed to save VPN configuration: VPN configuration permission denied or unavailable (read/write failed)",
                Locale::Zh
            ),
            "保存 VPN 配置失败：VPN 配置权限被拒绝或不可用（读写失败）"
        );
        assert_eq!(
            localize_error(
                "Configuration expired and could not be renewed (Unable to reach Dingo server: timeout). Tunnel disconnected.",
                Locale::Zh
            ),
            "配置已过期且无法续期（无法连接 Dingo 服务器：timeout），隧道已断开。"
        );
        assert_eq!(
            localize_error("profile not configured for account (HTTP 404)", Locale::Zh),
            "当前账号尚未配置档案（HTTP 404）"
        );
        assert_eq!(
            localize_error(
                "Failed to decrypt secret with Windows DPAPI (error 13): invalid data",
                Locale::Zh
            ),
            "使用 Windows DPAPI 解密凭据失败（错误 13）：invalid data"
        );
    }
}
