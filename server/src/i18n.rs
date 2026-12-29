//! Display-boundary error localization for `dingo-server` (English and Simplified Chinese).
//!
//! Parses `Accept-Language` request headers (defaulting to English) and renders typed API,
//! store-validation, and config-compiler errors at the HTTP response boundary without mutating
//! real configs, domains, node names, protocol keys, user values, logs, or signatures.

use axum::http::header::ACCEPT_LANGUAGE;
use axum::http::HeaderMap;

use crate::config_compiler::ConfigError;
use crate::store::{
    MAX_DIAGNOSTIC_BATCH, MAX_DIAGNOSTIC_LABEL_CHARS, MAX_DIAGNOSTIC_ROUTE_HOPS,
    MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS,
};

/// Supported API error response locales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    En,
    Zh,
}

impl Locale {
    /// Parse a single BCP 47 language tag (without `;q=` parameter).
    pub fn parse_tag(tag: &str) -> Option<Self> {
        let normalized = tag.trim().to_ascii_lowercase();
        if normalized == "zh" || normalized.starts_with("zh-") || normalized.starts_with("zh_") {
            Some(Self::Zh)
        } else if normalized == "en"
            || normalized.starts_with("en-")
            || normalized.starts_with("en_")
        {
            Some(Self::En)
        } else {
            None
        }
    }

    /// Parse an HTTP `Accept-Language` header honoring optional `q=` quality weights.
    /// Defaults to English when absent, unrecognized, or tied with English.
    pub fn from_accept_language(header: &str) -> Self {
        let mut best_en: f32 = -1.0;
        let mut best_zh: f32 = -1.0;
        let mut first_en: Option<usize> = None;
        let mut first_zh: Option<usize> = None;

        for (idx, part) in header.split(',').enumerate() {
            let mut segments = part.split(';');
            let Some(tag) = segments.next() else {
                continue;
            };
            let Some(locale) = Self::parse_tag(tag) else {
                continue;
            };
            let mut q: f32 = 1.0;
            for param in segments {
                let trimmed = param.trim();
                if let Some(raw_q) = trimmed
                    .strip_prefix("q=")
                    .or_else(|| trimmed.strip_prefix("Q="))
                {
                    if let Ok(parsed) = raw_q.trim().parse::<f32>() {
                        q = parsed;
                    } else {
                        q = 0.0;
                    }
                }
            }
            if !(q > 0.0 && q <= 1.0) {
                continue;
            }
            match locale {
                Self::En => {
                    if q > best_en {
                        best_en = q;
                        first_en = Some(idx);
                    }
                }
                Self::Zh => {
                    if q > best_zh {
                        best_zh = q;
                        first_zh = Some(idx);
                    }
                }
            }
        }

        if best_zh < 0.0 {
            return Self::En;
        }
        if best_en < 0.0 || best_zh > best_en {
            return Self::Zh;
        }
        if (best_zh - best_en).abs() < f32::EPSILON
            && first_zh.is_some_and(|zh_i| first_en.is_none_or(|en_i| zh_i < en_i))
        {
            return Self::Zh;
        }
        Self::En
    }

    /// Resolve `Locale` from HTTP request headers, defaulting to English.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        headers
            .get(ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
            .map(Self::from_accept_language)
            .unwrap_or(Self::En)
    }
}

/// Typed, display-boundary error messages carried by `ApiError` responses.
#[derive(Debug, Clone)]
pub enum ApiMessage {
    InternalServerError,
    ServerBusy,
    TooManyLoginAttempts,
    AdminInterfaceDisabled,
    MissingAuthorizationHeader,
    InvalidAuthorizationHeader,
    InvalidBearerToken,
    Unauthorized,
    InvalidCredentials,
    PasswordEmpty,
    PasswordTooLong(usize),
    PasswordControlChars,
    ProfileNotConfigured,
    ReportIdInvalidUuid,
    InvalidIntervalTimestamps,
    ReportIdAlreadyExists,
    DiagnosticsBatchTooLarge(usize),
    DiagnosticSampleMustBeEnded,
    InvalidWatchParam,
    TokenNotAllowedInUrl,
    LogoutBodyMustBeJsonObject,
    FromMustBeNonNegative,
    ToMustBeNonNegative,
    FromMustBeLeTo,
    BucketMustBePositive,
    LimitMustBeAtLeastOne,
    UpdateUserFieldsRequired,
    UserAlreadyExists(String),
    UserNotFound(String),
    DeviceNotFound,
    EmailsListEmpty,
    ConfigVersionConflict { current_version: u64 },
    StaleConfigVersion { current_version: u64 },
    CorruptSavedConfig(String),
    Config(ConfigError),
    StoreInvalidInput { message: String, with_prefix: bool },
    JsonDataError(String),
    JsonSyntaxError(String),
    MissingJsonContentType(String),
    PayloadTooLarge(String),
    JsonOther(String),
    QueryInvalid(String),
}

impl ApiMessage {
    pub fn render(&self, locale: Locale) -> String {
        match locale {
            Locale::En => self.render_en(),
            Locale::Zh => self.render_zh(),
        }
    }

    fn render_en(&self) -> String {
        match self {
            Self::InternalServerError => "internal server error".into(),
            Self::ServerBusy => "server busy, please try again later".into(),
            Self::TooManyLoginAttempts => {
                "too many login attempts, please try again later".into()
            }
            Self::AdminInterfaceDisabled => "admin interface is disabled".into(),
            Self::MissingAuthorizationHeader => "missing authorization header".into(),
            Self::InvalidAuthorizationHeader => "invalid authorization header".into(),
            Self::InvalidBearerToken => "invalid bearer token".into(),
            Self::Unauthorized => "unauthorized".into(),
            Self::InvalidCredentials => "invalid credentials".into(),
            Self::PasswordEmpty => "password cannot be empty".into(),
            Self::PasswordTooLong(max) => format!("password exceeds maximum of {max} bytes"),
            Self::PasswordControlChars => "password cannot contain control characters".into(),
            Self::ProfileNotConfigured => "profile not configured for account".into(),
            Self::ReportIdInvalidUuid => "report id must be a valid UUID".into(),
            Self::InvalidIntervalTimestamps => {
                "invalid interval timestamps: require 0 <= startedAt <= endedAt".into()
            }
            Self::ReportIdAlreadyExists => "report id already exists".into(),
            Self::DiagnosticsBatchTooLarge(max) => {
                format!("diagnostics batch exceeds maximum of {max} connections")
            }
            Self::DiagnosticSampleMustBeEnded => {
                "diagnostic connection sample must be ended (endedAt > 0)".into()
            }
            Self::InvalidWatchParam => "'watch' must be 0 or 1".into(),
            Self::TokenNotAllowedInUrl => "token must not be passed in URL query".into(),
            Self::LogoutBodyMustBeJsonObject => "logout body must be a JSON object".into(),
            Self::FromMustBeNonNegative => "'from' must be >= 0".into(),
            Self::ToMustBeNonNegative => "'to' must be >= 0".into(),
            Self::FromMustBeLeTo => "'from' must be <= 'to'".into(),
            Self::BucketMustBePositive => {
                "'bucket' must be a positive integer in milliseconds".into()
            }
            Self::LimitMustBeAtLeastOne => "'limit' must be >= 1".into(),
            Self::UpdateUserFieldsRequired => {
                "must specify at least one of 'disabled' or 'password'".into()
            }
            Self::UserAlreadyExists(email) => format!("user already exists: {email}"),
            Self::DeviceNotFound => "device not found".into(),
            Self::UserNotFound(email) => format!("user not found: {email}"),
            Self::EmailsListEmpty => "emails list cannot be empty".into(),
            Self::ConfigVersionConflict { current_version } => {
                format!("config version conflict: current version is {current_version}")
            }
            Self::StaleConfigVersion { current_version } => {
                format!("stale config version: current version is {current_version}")
            }
            Self::CorruptSavedConfig(detail) => format!("corrupt saved config: {detail}"),
            Self::Config(err) => err.localize(Locale::En),
            Self::StoreInvalidInput {
                message,
                with_prefix,
            } => {
                if *with_prefix {
                    format!("invalid input: {message}")
                } else {
                    message.clone()
                }
            }
            Self::JsonDataError(raw)
            | Self::JsonSyntaxError(raw)
            | Self::MissingJsonContentType(raw)
            | Self::PayloadTooLarge(raw)
            | Self::JsonOther(raw)
            | Self::QueryInvalid(raw) => raw.clone(),
        }
    }

    fn render_zh(&self) -> String {
        match self {
            Self::InternalServerError => "服务器内部错误".into(),
            Self::ServerBusy => "服务器繁忙，请稍后再试".into(),
            Self::TooManyLoginAttempts => "登录尝试过于频繁，请稍后再试".into(),
            Self::AdminInterfaceDisabled => "管理接口未启用".into(),
            Self::MissingAuthorizationHeader => "缺少认证请求头".into(),
            Self::InvalidAuthorizationHeader => "认证请求头无效".into(),
            Self::InvalidBearerToken => "Bearer 令牌无效".into(),
            Self::Unauthorized => "未授权".into(),
            Self::InvalidCredentials => "邮箱或密码错误".into(),
            Self::PasswordEmpty => "密码不能为空".into(),
            Self::PasswordTooLong(max) => format!("密码长度超过上限（最多 {max} 字节）"),
            Self::PasswordControlChars => "密码不能包含控制字符".into(),
            Self::ProfileNotConfigured => "当前账号尚未配置档案".into(),
            Self::ReportIdInvalidUuid => "上报 ID 必须是有效的 UUID".into(),
            Self::InvalidIntervalTimestamps => {
                "无效的时间区间：需要满足 0 <= startedAt <= endedAt".into()
            }
            Self::ReportIdAlreadyExists => "上报 ID 已存在".into(),
            Self::DiagnosticsBatchTooLarge(max) => {
                format!("诊断批次超过上限（最多 {max} 条连接）")
            }
            Self::DiagnosticSampleMustBeEnded => "诊断连接样本必须已结束（endedAt > 0）".into(),
            Self::InvalidWatchParam => "参数 'watch' 必须为 0 或 1".into(),
            Self::TokenNotAllowedInUrl => "禁止在 URL 查询参数中传递令牌".into(),
            Self::LogoutBodyMustBeJsonObject => "退出登录请求体必须是 JSON 对象".into(),
            Self::FromMustBeNonNegative => "参数 'from' 必须 >= 0".into(),
            Self::ToMustBeNonNegative => "参数 'to' 必须 >= 0".into(),
            Self::FromMustBeLeTo => "参数 'from' 必须 <= 'to'".into(),
            Self::BucketMustBePositive => "参数 'bucket' 必须为正整数（毫秒）".into(),
            Self::LimitMustBeAtLeastOne => "参数 'limit' 必须 >= 1".into(),
            Self::UpdateUserFieldsRequired => "必须至少指定 'disabled' 或 'password' 之一".into(),
            Self::UserAlreadyExists(email) => format!("用户已存在：{email}"),
            Self::DeviceNotFound => "未找到设备".into(),
            Self::UserNotFound(email) => format!("未找到用户：{email}"),
            Self::EmailsListEmpty => "邮箱列表不能为空".into(),
            Self::ConfigVersionConflict { current_version } => {
                format!("配置版本冲突：当前版本为 {current_version}")
            }
            Self::StaleConfigVersion { current_version } => {
                format!("配置版本已过期：当前版本为 {current_version}")
            }
            Self::CorruptSavedConfig(detail) => format!("已保存的配置已损坏：{detail}"),
            Self::Config(err) => err.localize(Locale::Zh),
            Self::StoreInvalidInput { message, .. } => localize_store_invalid_input_zh(message),
            Self::JsonDataError(_) => "请求体 JSON 字段无效或缺失".into(),
            Self::JsonSyntaxError(_) => "请求体 JSON 语法无效".into(),
            Self::MissingJsonContentType(_) => "请求头缺少 Content-Type: application/json".into(),
            Self::PayloadTooLarge(_) => "请求体大小超过限制".into(),
            Self::JsonOther(_) => "无效的 JSON 请求体".into(),
            Self::QueryInvalid(_) => "无效的查询参数".into(),
        }
    }
}

fn localize_store_invalid_input_zh(msg: &str) -> String {
    match msg {
        "profile YAML cannot be empty" => "配置 YAML 不能为空".into(),
        "diagnostic connection id must be a valid UUID" => "诊断连接 ID 必须是有效的 UUID".into(),
        "invalid connection timestamps: require 0 <= startedAt <= endedAt" => {
            "无效的连接时间戳：需要满足 0 <= startedAt <= endedAt".into()
        }
        "uploaded exceeds i64 range" => "uploaded 超出 64 位整数范围".into(),
        "downloaded exceeds i64 range" => "downloaded 超出 64 位整数范围".into(),
        "revision exceeds i64 range" => "revision 超出 64 位整数范围".into(),
        "must specify at least one of 'disabled' or 'password'" => {
            "必须至少指定 'disabled' 或 'password' 之一".into()
        }
        "invalid interval timestamps: require 0 <= startedAt <= endedAt" => {
            "无效的时间区间：需要满足 0 <= startedAt <= endedAt".into()
        }
        "bucket must be a positive integer in milliseconds" => {
            "bucket 必须为正整数（毫秒）".into()
        }
        "from must be >= 0" => "from 必须 >= 0".into(),
        "to must be >= 0" => "to 必须 >= 0".into(),
        "require from <= to" => "需要满足 from <= to".into(),
        "domain filter contains disallowed control characters" => {
            "域名过滤条件包含不允许的控制字符".into()
        }
        "route filter contains disallowed control characters" => {
            "路由过滤条件包含不允许的控制字符".into()
        }
        "emails list cannot be empty" => "邮箱列表不能为空".into(),
        "no saved configuration version to publish; save a configuration first" => {
            "没有可发布的已保存配置版本，请先保存配置".into()
        }
        "compiled YAML cannot be empty" => "编译后的 YAML 不能为空".into(),
        "invalid email address" => "邮箱地址无效".into(),
        "email must contain '@'" => "邮箱地址必须包含 '@'".into(),
        "deviceId must be 1..=128 characters" => "deviceId 长度必须为 1..=128 个字符".into(),
        "deviceId contains disallowed characters" => "deviceId 包含不允许的字符".into(),
        "domain must be a non-empty ASCII hostname" => "域名必须为非空的 ASCII 主机名".into(),
        "domain must be a bare hostname without scheme, port, path, or control characters" => {
            "域名必须为纯主机名，不能包含协议、端口、路径或控制字符".into()
        }
        "domain length must be 1..=253 characters" => "域名长度必须为 1..=253 个字符".into(),
        "domain must be a hostname, not an IP address" => "域名必须为主机名，不能是 IP 地址".into(),
        "invalid hostname label" => "无效的主机名标签".into(),
        "hostname label cannot start or end with '-'" => {
            "主机名标签不能以 '-' 开头或结尾".into()
        }
        "hostname contains disallowed characters" => "主机名包含不允许的字符".into(),
        "domain must be a hostname, not a numeric address" => {
            "域名必须为主机名，不能是纯数字地址".into()
        }
        "domain must be a hostname, not a hex address" => {
            "域名必须为主机名，不能是十六进制地址".into()
        }
        "route label contains disallowed control, URL, or credential characters" => {
            "路由标签包含不允许的控制字符、URL 或凭据字符".into()
        }
        "route label must not be a raw IP address" => "路由标签不能是原始 IP 地址".into(),
        "network contains disallowed control characters" => "network 包含不允许的控制字符".into(),
        "network must be one of: tcp, udp" => "network 必须为 tcp 或 udp".into(),
        "status contains disallowed control characters" => "status 包含不允许的控制字符".into(),
        "diagnostic connection status must be an ended status: closed, blocked, failed, timeout" => {
            "诊断连接状态必须为已结束状态：closed、blocked、failed 或 timeout".into()
        }
        "status must be one of: active, closed, blocked, failed, timeout" => {
            "status 必须为 active、closed、blocked、failed 或 timeout".into()
        }
        "latencyMs exceeds i64 range" => "latencyMs 超出 64 位整数范围".into(),
        "stage filter is not a known stage" => "stage 过滤条件不是已知阶段".into(),
        "reason filter is not a known reason" => "reason 过滤条件不是已知原因".into(),
        "appProtocol filter is not a known protocol" => "appProtocol 过滤条件不是已知协议".into(),
        "proxyProtocol filter is not a valid protocol identifier" => {
            "proxyProtocol 过滤条件不是有效的协议标识".into()
        }
        "port filter must be 1..=65535" => "port 过滤条件必须为 1..=65535".into(),
        "connectionId filter must be a valid UUID" => {
            "connectionId 过滤条件必须为有效的 UUID".into()
        }
        "network filter contains disallowed control characters" => {
            "network 过滤条件包含不允许的控制字符".into()
        }
        "status filter contains disallowed control characters" => {
            "status 过滤条件包含不允许的控制字符".into()
        }
        other => {
            if other
                == format!("diagnostics batch exceeds maximum of {MAX_DIAGNOSTIC_BATCH} connections")
            {
                format!("诊断批次超过上限（最多 {MAX_DIAGNOSTIC_BATCH} 条连接）")
            } else if other == format!("route exceeds maximum of {MAX_DIAGNOSTIC_ROUTE_HOPS} hops")
            {
                format!("路由跳数超过上限（最多 {MAX_DIAGNOSTIC_ROUTE_HOPS} 跳）")
            } else if other
                == format!(
                    "route label must be 1..={MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS} characters"
                )
            {
                format!("路由标签长度必须为 1..={MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS} 个字符")
            } else if let Some(field) = other
                .strip_suffix(" contains disallowed control, URL, or credential characters")
            {
                format!("{field} 包含不允许的控制字符、URL 或凭据字符")
            } else if let Some(field) =
                other.strip_suffix(&format!(" must be 1..={MAX_DIAGNOSTIC_LABEL_CHARS} characters"))
            {
                format!("{field} 长度必须为 1..={MAX_DIAGNOSTIC_LABEL_CHARS} 个字符")
            } else if let Some(field) = other.strip_suffix(" must not be a raw IP address") {
                format!("{field} 不能是原始 IP 地址")
            } else if let Some(field) =
                other.strip_suffix(" filter contains disallowed control characters")
            {
                format!("{field} 过滤条件包含不允许的控制字符")
            } else if let Some(field) = other.strip_suffix(&format!(
                " filter must be 1..={MAX_DIAGNOSTIC_LABEL_CHARS} characters"
            )) {
                format!("{field} 过滤条件长度必须为 1..={MAX_DIAGNOSTIC_LABEL_CHARS} 个字符")
            } else {
                other.to_owned()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_language_parsing_respects_weights_and_defaults_to_en() {
        assert_eq!(Locale::from_accept_language(""), Locale::En);
        assert_eq!(Locale::from_accept_language("en"), Locale::En);
        assert_eq!(Locale::from_accept_language("zh"), Locale::Zh);
        assert_eq!(Locale::from_accept_language("zh-CN,zh;q=0.9,en;q=0.8"), Locale::Zh);
        assert_eq!(Locale::from_accept_language("en-US,en;q=0.9,zh-CN;q=0.8"), Locale::En);
        assert_eq!(Locale::from_accept_language("fr-FR,fr;q=0.9"), Locale::En);
        assert_eq!(Locale::from_accept_language("zh;q=0, en;q=0.5"), Locale::En);
        assert_eq!(Locale::from_accept_language("zh;q=0"), Locale::En);
        assert_eq!(Locale::from_accept_language("zh;q=0.8, en;q=0.8"), Locale::Zh);
        assert_eq!(Locale::from_accept_language("en;q=0.8, zh;q=0.8"), Locale::En);
    }
}
