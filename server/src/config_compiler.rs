use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Deserializer, Serialize};

use crate::i18n::Locale;

pub const MAX_NODES: usize = 512;
pub const MAX_GROUPS: usize = 128;
pub const MAX_RULE_SETS: usize = 128;
pub const MAX_RULES: usize = 4096;
pub const MAX_GROUP_PROXIES: usize = 512;
pub const MAX_RULE_SET_PAYLOAD: usize = 16_384;
pub const MAX_TOTAL_RULE_SET_PAYLOAD: usize = 65_536;

pub const MAX_NAME_CHARS: usize = 128;
pub const MAX_FIELD_BYTES: usize = 512;
pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_GROUP_INTERVAL_SECS: i64 = 86_400;
pub const MAX_RULE_SET_INTERVAL_SECS: i64 = 2_592_000;

const RESERVED_NAMES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "GLOBAL",
    "MATCH",
    "PASS",
    "PASS-RULE",
    "COMPATIBLE",
];

const BUILTIN_TARGETS: &[&str] = &["DIRECT", "REJECT"];

const NO_RESOLVE_RULE_TYPES: &[&str] = &["IP-CIDR", "IP-CIDR6", "GEOIP", "RULE-SET"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorCtx {
    Path(String),
    Node(String),
    Group(String),
    RuleSet(String),
    RuleSetPayload { name: String, idx: usize },
    Field { parent: Box<ErrorCtx>, field: &'static str },
}

impl ErrorCtx {
    fn path(s: impl Into<String>) -> Self {
        Self::Path(s.into())
    }

    fn field(&self, field: &'static str) -> Self {
        Self::Field {
            parent: Box::new(self.clone()),
            field,
        }
    }

    pub fn render(&self, locale: Locale) -> String {
        match (self, locale) {
            (Self::Path(p), _) => p.clone(),
            (Self::Node(n), Locale::En) => format!("node '{n}'"),
            (Self::Node(n), Locale::Zh) => format!("节点 '{n}'"),
            (Self::Group(n), Locale::En) => format!("group '{n}'"),
            (Self::Group(n), Locale::Zh) => format!("策略组 '{n}'"),
            (Self::RuleSet(n), Locale::En) => format!("ruleSet '{n}'"),
            (Self::RuleSet(n), Locale::Zh) => format!("规则集 '{n}'"),
            (Self::RuleSetPayload { name, idx }, Locale::En) => {
                format!("ruleSet '{name}'.payload[{idx}]")
            }
            (Self::RuleSetPayload { name, idx }, Locale::Zh) => {
                format!("规则集 '{name}'.payload[{idx}]")
            }
            (Self::Field { parent, field }, Locale::En) => {
                format!("{}: {field}", parent.render(Locale::En))
            }
            (Self::Field { parent, field }, Locale::Zh) => {
                let label = if *field == "URL host" { "URL 主机" } else { *field };
                format!("{} 的 {label}", parent.render(Locale::Zh))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub kind: ConfigErrorKind,
}

impl ConfigError {
    pub fn new(kind: ConfigErrorKind) -> Self {
        Self { kind }
    }

    pub fn localize(&self, locale: Locale) -> String {
        self.kind.render(locale)
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.kind.render(Locale::En))
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigErrorKind {
    TooManyNodes(usize),
    TooManyGroups(usize),
    TooManyRuleSets(usize),
    TooManyRules(usize),
    UnsupportedNodeType { ctx: String, node_type: String },
    DraftPortOutOfRange { ctx: String },
    UnsupportedGroupType { ctx: String, group_type: String },
    TooManyGroupProxies { ctx: String, max: usize },
    DraftGroupIntervalOutOfRange { ctx: String, max: i64 },
    UnsupportedRuleSetBehavior { ctx: String, behavior: String },
    UnsupportedRuleSetType { ctx: String, set_type: String },
    TooManyRuleSetPayload { ctx: String, max: usize },
    TooManyTotalRuleSetPayload(usize),
    DraftRuleSetIntervalOutOfRange { ctx: String, max: i64 },
    UnsupportedRuleSetFormat { ctx: String, format: String },
    RuleSetMrsUnsupportedBehavior { ctx: String, behavior: String },
    RuleSetMrsOnlyHttp { idx: usize, name: String },
    UnsupportedRuleType { ctx: String, rule_type: String },
    DialerProxyOnlySocks5 { idx: usize, name: String },
    DuplicateAdapterName(String),
    NodePortOutOfRange { name: String },
    NodePasswordRequired { name: String, node_type: String },
    Socks5AuthPairRequired { name: String },
    DialerProxySelfReference { name: String },
    DialerProxyNotDeclared { name: String, dialer_proxy: String },
    GroupProxiesEmpty { name: String },
    GroupProxyEmpty { name: String, idx: usize },
    GroupSelfReference { name: String },
    GroupDuplicateMember { name: String, member: String },
    GroupIntervalOutOfRange { name: String, max: i64 },
    DialerProxyNotFound { name: String, dialer_proxy: String },
    GroupMemberNotFound { name: String, member: String },
    DuplicateRuleSetName(String),
    InlineRuleSetEmpty { name: String },
    RuleSetIntervalOutOfRange { name: String, max: i64 },
    RuleTargetEmpty { ctx: String },
    RuleTargetInvalid { ctx: String, target: String },
    InvalidDomainKeyword { ctx: ErrorCtx, value: String },
    RuleSetNotFound { ctx: String, name: String },
    FallbackTargetInvalid { target: String },
    FieldTooLong { field: String, max_bytes: usize },
    FieldControlChars { field: String },
    NameEmpty { ctx: ErrorCtx },
    NameTooLong { ctx: ErrorCtx, name: String, max_chars: usize },
    NameContainsComma { ctx: ErrorCtx, name: String },
    NameReserved { ctx: ErrorCtx, name: String },
    ServerLengthInvalid { ctx: ErrorCtx },
    ServerMustBeBareHost { ctx: ErrorCtx, value: String },
    ServerInvalidHost { ctx: ErrorCtx, value: String },
    HostnameInvalidAscii { ctx: ErrorCtx, host: String },
    HostnameEdgeDot { ctx: ErrorCtx, host: String },
    HostnameInvalidLabel { ctx: ErrorCtx, host: String },
    HostnameLabelEdgeHyphen { ctx: ErrorCtx, host: String },
    HostnameDisallowedChars { ctx: ErrorCtx, host: String },
    UrlInvalid { ctx: ErrorCtx, url: String },
    UrlSchemeInvalid { ctx: ErrorCtx },
    UrlInvalidAuthority { ctx: ErrorCtx, url: String },
    UrlUnclosedIpv6 { ctx: ErrorCtx, url: String },
    UrlInvalidIpv6 { ctx: ErrorCtx, url: String },
    UrlInvalidPort { ctx: ErrorCtx, url: String },
    UrlPortOutOfRange { ctx: ErrorCtx },
    UrlMissingHost { ctx: ErrorCtx, url: String },
    CidrMissingSlash { ctx: ErrorCtx, value: String },
    CidrInvalidPrefix { ctx: ErrorCtx, value: String },
    CidrInvalidV4 { ctx: ErrorCtx, value: String },
    CidrInvalidV6 { ctx: ErrorCtx, value: String },
    CidrInvalid { ctx: ErrorCtx, value: String },
    StrictDomainInvalid { ctx: ErrorCtx, value: String },
    GeoipInvalid { ctx: ErrorCtx, value: String },
    DomainPatternInvalid { ctx: ErrorCtx, value: String },
    DomainPatternDisallowedChars { ctx: ErrorCtx, value: String },
    DomainPatternEmpty { ctx: ErrorCtx, value: String },
    DomainPatternInvalidLabel { ctx: ErrorCtx, value: String },
    DomainPatternInvalidNamedLabel { ctx: ErrorCtx, label: String, value: String },
    DomainPatternLabelDisallowedChars { ctx: ErrorCtx, value: String },
    ClassicalEmpty { ctx: ErrorCtx },
    ClassicalInvalidForm { ctx: ErrorCtx, value: String },
    ClassicalUnsupportedFlag { ctx: ErrorCtx, flag: String },
    NoResolveInvalid { ctx: ErrorCtx, rule_type: String },
    NetworkInvalid { ctx: ErrorCtx },
    ClassicalUnsupportedType { ctx: ErrorCtx, rule_type: String },
    PortRangeInvalid { ctx: ErrorCtx, value: String },
    PortInvalid { ctx: ErrorCtx, value: String },
    PortOutOfRange { ctx: ErrorCtx },
    DependencyCycle(Vec<String>),
}

impl ConfigErrorKind {
    pub fn render(&self, locale: Locale) -> String {
        match locale {
            Locale::En => self.render_en(),
            Locale::Zh => self.render_zh(),
        }
    }

    fn render_en(&self) -> String {
        match self {
            Self::TooManyNodes(n) => format!("nodes exceed maximum of {n}"),
            Self::TooManyGroups(n) => format!("groups exceed maximum of {n}"),
            Self::TooManyRuleSets(n) => format!("ruleSets exceed maximum of {n}"),
            Self::TooManyRules(n) => format!("rules exceed maximum of {n}"),
            Self::UnsupportedNodeType { ctx, node_type } => format!(
                "{ctx}.type '{node_type}' is unsupported (expected anytls, hysteria2, or socks5)"
            ),
            Self::DraftPortOutOfRange { ctx } => format!("{ctx}.port must be in 0..=65535"),
            Self::UnsupportedGroupType { ctx, group_type } => format!(
                "{ctx}.type '{group_type}' is unsupported (expected fallback, url-test, or load-balance)"
            ),
            Self::TooManyGroupProxies { ctx, max } => {
                format!("{ctx}.proxies exceeds maximum of {max} entries")
            }
            Self::DraftGroupIntervalOutOfRange { ctx, max } => {
                format!("{ctx}.interval must be in 0..={max}")
            }
            Self::UnsupportedRuleSetBehavior { ctx, behavior } => format!(
                "{ctx}.behavior '{behavior}' is unsupported (expected domain, ipcidr, or classical)"
            ),
            Self::UnsupportedRuleSetType { ctx, set_type } => {
                format!("{ctx}.type '{set_type}' is unsupported (expected inline or http)")
            }
            Self::TooManyRuleSetPayload { ctx, max } => {
                format!("{ctx}.payload exceeds maximum of {max} entries")
            }
            Self::TooManyTotalRuleSetPayload(n) => {
                format!("total ruleSet payload entries exceed maximum of {n}")
            }
            Self::DraftRuleSetIntervalOutOfRange { ctx, max } => {
                format!("{ctx}.interval must be in 0..={max}")
            }
            Self::UnsupportedRuleSetFormat { ctx, format } => {
                format!("{ctx}.format '{format}' is unsupported (expected yaml, text, or mrs)")
            }
            Self::RuleSetMrsUnsupportedBehavior { ctx, behavior } => format!(
                "{ctx}.format 'mrs' does not support behavior '{behavior}' (expected domain or ipcidr)"
            ),
            Self::RuleSetMrsOnlyHttp { idx, name } => {
                format!("ruleSets[{idx}] '{name}': format 'mrs' is only supported on http ruleSets")
            }
            Self::UnsupportedRuleType { ctx, rule_type } => {
                format!("{ctx}.type '{rule_type}' is unsupported")
            }
            Self::DialerProxyOnlySocks5 { idx, name } => {
                format!("nodes[{idx}] '{name}': dialerProxy is only supported on socks5 nodes")
            }
            Self::DuplicateAdapterName(name) => format!("duplicate node/group name '{name}'"),
            Self::NodePortOutOfRange { name } => {
                format!("node '{name}': port must be in 1..=65535")
            }
            Self::NodePasswordRequired { name, node_type } => {
                format!("node '{name}': {node_type} requires a non-empty password")
            }
            Self::Socks5AuthPairRequired { name } => {
                format!("node '{name}': socks5 requires both username and password, or neither")
            }
            Self::DialerProxySelfReference { name } => {
                format!("node '{name}': dialerProxy cannot reference itself")
            }
            Self::DialerProxyNotDeclared { name, dialer_proxy } => format!(
                "node '{name}': dialerProxy '{dialer_proxy}' must reference a declared node or group"
            ),
            Self::GroupProxiesEmpty { name } => format!("group '{name}': proxies cannot be empty"),
            Self::GroupProxyEmpty { name, idx } => {
                format!("group '{name}'.proxies[{idx}] cannot be empty")
            }
            Self::GroupSelfReference { name } => format!("group '{name}' cannot include itself"),
            Self::GroupDuplicateMember { name, member } => {
                format!("group '{name}': duplicate member '{member}'")
            }
            Self::GroupIntervalOutOfRange { name, max } => {
                format!("group '{name}': interval must be in 1..={max}")
            }
            Self::DialerProxyNotFound { name, dialer_proxy } => {
                format!("node '{name}': dialerProxy '{dialer_proxy}' does not exist")
            }
            Self::GroupMemberNotFound { name, member } => {
                format!("group '{name}': member '{member}' does not exist")
            }
            Self::DuplicateRuleSetName(name) => format!("duplicate ruleSet name '{name}'"),
            Self::InlineRuleSetEmpty { name } => {
                format!("ruleSet '{name}': inline ruleSet requires at least one payload entry")
            }
            Self::RuleSetIntervalOutOfRange { name, max } => {
                format!("ruleSet '{name}': interval must be in 1..={max}")
            }
            Self::RuleTargetEmpty { ctx } => format!("{ctx}: target cannot be empty"),
            Self::RuleTargetInvalid { ctx, target } => format!(
                "{ctx}: target '{target}' does not match any node, group, DIRECT, or REJECT"
            ),
            Self::InvalidDomainKeyword { ctx, value } => {
                format!("{}: invalid DOMAIN-KEYWORD '{value}'", ctx.render(Locale::En))
            }
            Self::RuleSetNotFound { ctx, name } => {
                format!("{ctx}: RULE-SET '{name}' does not match any declared ruleSet")
            }
            Self::FallbackTargetInvalid { target } => format!(
                "fallback target '{target}' does not match any node, group, DIRECT, or REJECT"
            ),
            Self::FieldTooLong { field, max_bytes } => {
                format!("{field} exceeds maximum length of {max_bytes} bytes")
            }
            Self::FieldControlChars { field } => {
                format!("{field} contains disallowed control characters")
            }
            Self::NameEmpty { ctx } => format!("{} cannot be empty", ctx.render(Locale::En)),
            Self::NameTooLong { ctx, name, max_chars } => format!(
                "{} '{name}' exceeds maximum of {max_chars} characters",
                ctx.render(Locale::En)
            ),
            Self::NameContainsComma { ctx, name } => {
                format!("{} '{name}' cannot contain ','", ctx.render(Locale::En))
            }
            Self::NameReserved { ctx, name } => format!(
                "{} '{name}' conflicts with reserved built-in name",
                ctx.render(Locale::En)
            ),
            Self::ServerLengthInvalid { ctx } => {
                format!("{}: server must be 1..=253 characters", ctx.render(Locale::En))
            }
            Self::ServerMustBeBareHost { ctx, value } => format!(
                "{}: server '{value}' must be a bare hostname or IP literal",
                ctx.render(Locale::En)
            ),
            Self::ServerInvalidHost { ctx, value } => format!(
                "{}: server '{value}' is not a valid hostname or IP literal",
                ctx.render(Locale::En)
            ),
            Self::HostnameInvalidAscii { ctx, host } => {
                format!("{} '{host}' must be a valid ASCII hostname", ctx.render(Locale::En))
            }
            Self::HostnameEdgeDot { ctx, host } => {
                format!("{} '{host}' cannot start or end with '.'", ctx.render(Locale::En))
            }
            Self::HostnameInvalidLabel { ctx, host } => {
                format!("{} '{host}' has an invalid DNS label", ctx.render(Locale::En))
            }
            Self::HostnameLabelEdgeHyphen { ctx, host } => format!(
                "{} '{host}' label cannot start or end with '-'",
                ctx.render(Locale::En)
            ),
            Self::HostnameDisallowedChars { ctx, host } => format!(
                "{} '{host}' contains disallowed hostname characters",
                ctx.render(Locale::En)
            ),
            Self::UrlInvalid { ctx, url } => {
                format!("{}: invalid URL '{url}'", ctx.render(Locale::En))
            }
            Self::UrlSchemeInvalid { ctx } => {
                format!("{}: URL must start with http:// or https://", ctx.render(Locale::En))
            }
            Self::UrlInvalidAuthority { ctx, url } => {
                format!("{}: URL '{url}' has invalid authority", ctx.render(Locale::En))
            }
            Self::UrlUnclosedIpv6 { ctx, url } => {
                format!("{}: URL '{url}' has unclosed IPv6 bracket", ctx.render(Locale::En))
            }
            Self::UrlInvalidIpv6 { ctx, url } => {
                format!("{}: URL '{url}' has invalid IPv6 host", ctx.render(Locale::En))
            }
            Self::UrlInvalidPort { ctx, url } => {
                format!("{}: URL '{url}' has invalid port", ctx.render(Locale::En))
            }
            Self::UrlPortOutOfRange { ctx } => {
                format!("{}: URL port must be 1..=65535", ctx.render(Locale::En))
            }
            Self::UrlMissingHost { ctx, url } => {
                format!("{}: URL '{url}' is missing a host", ctx.render(Locale::En))
            }
            Self::CidrMissingSlash { ctx, value } => {
                format!("{}: '{value}' must be in IP/prefix CIDR form", ctx.render(Locale::En))
            }
            Self::CidrInvalidPrefix { ctx, value } => {
                format!("{}: invalid CIDR prefix in '{value}'", ctx.render(Locale::En))
            }
            Self::CidrInvalidV4 { ctx, value } => {
                format!("{}: '{value}' is not a valid IPv4 CIDR", ctx.render(Locale::En))
            }
            Self::CidrInvalidV6 { ctx, value } => {
                format!("{}: '{value}' is not a valid IPv6 CIDR", ctx.render(Locale::En))
            }
            Self::CidrInvalid { ctx, value } => {
                format!("{}: '{value}' is not a valid IP CIDR", ctx.render(Locale::En))
            }
            Self::StrictDomainInvalid { ctx, value } => format!(
                "{}: '{value}' must be a concrete hostname without wildcards or commas",
                ctx.render(Locale::En)
            ),
            Self::GeoipInvalid { ctx, value } => format!(
                "{}: invalid GEOIP code '{value}' (expected 2-letter ISO code or LAN/PRIVATE)",
                ctx.render(Locale::En)
            ),
            Self::DomainPatternInvalid { ctx, value } => {
                format!("{}: invalid domain pattern '{value}'", ctx.render(Locale::En))
            }
            Self::DomainPatternDisallowedChars { ctx, value } => format!(
                "{}: domain pattern '{value}' contains disallowed characters",
                ctx.render(Locale::En)
            ),
            Self::DomainPatternEmpty { ctx, value } => {
                format!("{}: dead or empty domain pattern '{value}'", ctx.render(Locale::En))
            }
            Self::DomainPatternInvalidLabel { ctx, value } => {
                format!("{}: invalid label in domain pattern '{value}'", ctx.render(Locale::En))
            }
            Self::DomainPatternInvalidNamedLabel { ctx, label, value } => format!(
                "{}: invalid label '{label}' in domain pattern '{value}'",
                ctx.render(Locale::En)
            ),
            Self::DomainPatternLabelDisallowedChars { ctx, value } => format!(
                "{}: disallowed characters in domain pattern '{value}'",
                ctx.render(Locale::En)
            ),
            Self::ClassicalEmpty { ctx } => {
                format!("{}: classical entry cannot be empty", ctx.render(Locale::En))
            }
            Self::ClassicalInvalidForm { ctx, value } => format!(
                "{}: classical entry '{value}' must have form TYPE,VALUE[,no-resolve]",
                ctx.render(Locale::En)
            ),
            Self::ClassicalUnsupportedFlag { ctx, flag } => format!(
                "{}: unsupported classical flag '{flag}' (only no-resolve is supported)",
                ctx.render(Locale::En)
            ),
            Self::NoResolveInvalid { ctx, rule_type } => {
                format!("{}: no-resolve is not valid for {rule_type}", ctx.render(Locale::En))
            }
            Self::NetworkInvalid { ctx } => {
                format!("{}: NETWORK must be tcp or udp", ctx.render(Locale::En))
            }
            Self::ClassicalUnsupportedType { ctx, rule_type } => {
                format!("{}: unsupported classical rule type '{rule_type}'", ctx.render(Locale::En))
            }
            Self::PortRangeInvalid { ctx, value } => {
                format!("{}: invalid port range '{value}'", ctx.render(Locale::En))
            }
            Self::PortInvalid { ctx, value } => {
                format!("{}: invalid port '{value}'", ctx.render(Locale::En))
            }
            Self::PortOutOfRange { ctx } => {
                format!("{}: port must be 1..=65535", ctx.render(Locale::En))
            }
            Self::DependencyCycle(cycle) => {
                format!("dependency cycle detected: {}", cycle.join(" -> "))
            }
        }
    }

    fn render_zh(&self) -> String {
        match self {
            Self::TooManyNodes(n) => format!("节点数量超过上限（最多 {n} 个）"),
            Self::TooManyGroups(n) => format!("策略组数量超过上限（最多 {n} 个）"),
            Self::TooManyRuleSets(n) => format!("规则集数量超过上限（最多 {n} 个）"),
            Self::TooManyRules(n) => format!("规则数量超过上限（最多 {n} 条）"),
            Self::UnsupportedNodeType { ctx, node_type } => format!(
                "{ctx}.type 不支持类型 '{node_type}'（仅支持 anytls、hysteria2 或 socks5）"
            ),
            Self::DraftPortOutOfRange { ctx } => format!("{ctx}.port 必须在 0..=65535 之间"),
            Self::UnsupportedGroupType { ctx, group_type } => format!(
                "{ctx}.type 不支持类型 '{group_type}'（仅支持 fallback、url-test 或 load-balance）"
            ),
            Self::TooManyGroupProxies { ctx, max } => {
                format!("{ctx}.proxies 成员数量超过上限（最多 {max} 项）")
            }
            Self::DraftGroupIntervalOutOfRange { ctx, max } => {
                format!("{ctx}.interval 必须在 0..={max} 之间")
            }
            Self::UnsupportedRuleSetBehavior { ctx, behavior } => format!(
                "{ctx}.behavior 不支持行为 '{behavior}'（仅支持 domain、ipcidr 或 classical）"
            ),
            Self::UnsupportedRuleSetType { ctx, set_type } => {
                format!("{ctx}.type 不支持类型 '{set_type}'（仅支持 inline 或 http）")
            }
            Self::TooManyRuleSetPayload { ctx, max } => {
                format!("{ctx}.payload 条目数量超过上限（最多 {max} 条）")
            }
            Self::TooManyTotalRuleSetPayload(n) => {
                format!("所有规则集的 payload 总条目数超过上限（最多 {n} 条）")
            }
            Self::DraftRuleSetIntervalOutOfRange { ctx, max } => {
                format!("{ctx}.interval 必须在 0..={max} 之间")
            }
            Self::UnsupportedRuleSetFormat { ctx, format } => {
                format!("{ctx}.format 不支持格式 '{format}'（仅支持 yaml、text 或 mrs）")
            }
            Self::RuleSetMrsUnsupportedBehavior { ctx, behavior } => format!(
                "{ctx}.format 'mrs' 不支持行为 '{behavior}'（仅支持 domain 或 ipcidr）"
            ),
            Self::RuleSetMrsOnlyHttp { idx, name } => {
                format!("规则集 ruleSets[{idx}] '{name}'：format 'mrs' 仅支持 http 规则集")
            }
            Self::UnsupportedRuleType { ctx, rule_type } => {
                format!("{ctx}.type 不支持规则类型 '{rule_type}'")
            }
            Self::DialerProxyOnlySocks5 { idx, name } => {
                format!("节点 nodes[{idx}] '{name}'：dialerProxy 仅支持 socks5 节点")
            }
            Self::DuplicateAdapterName(name) => format!("节点或策略组名称 '{name}' 重复"),
            Self::NodePortOutOfRange { name } => format!("节点 '{name}'：端口必须在 1..=65535 之间"),
            Self::NodePasswordRequired { name, node_type } => {
                format!("节点 '{name}'：{node_type} 需要填写非空密码")
            }
            Self::Socks5AuthPairRequired { name } => {
                format!("节点 '{name}'：socks5 的用户名和密码必须同时填写或同时留空")
            }
            Self::DialerProxySelfReference { name } => {
                format!("节点 '{name}'：dialerProxy 不能引用自身")
            }
            Self::DialerProxyNotDeclared { name, dialer_proxy } => format!(
                "节点 '{name}'：dialerProxy '{dialer_proxy}' 必须引用已声明的节点或策略组"
            ),
            Self::GroupProxiesEmpty { name } => format!("策略组 '{name}'：proxies 不能为空"),
            Self::GroupProxyEmpty { name, idx } => {
                format!("策略组 '{name}'.proxies[{idx}] 不能为空")
            }
            Self::GroupSelfReference { name } => format!("策略组 '{name}' 不能包含自身"),
            Self::GroupDuplicateMember { name, member } => {
                format!("策略组 '{name}'：成员 '{member}' 重复")
            }
            Self::GroupIntervalOutOfRange { name, max } => {
                format!("策略组 '{name}'：interval 必须在 1..={max} 之间")
            }
            Self::DialerProxyNotFound { name, dialer_proxy } => {
                format!("节点 '{name}'：dialerProxy '{dialer_proxy}' 不存在")
            }
            Self::GroupMemberNotFound { name, member } => {
                format!("策略组 '{name}'：成员 '{member}' 不存在")
            }
            Self::DuplicateRuleSetName(name) => format!("规则集名称 '{name}' 重复"),
            Self::InlineRuleSetEmpty { name } => {
                format!("规则集 '{name}'：inline 规则集至少需要一条 payload 条目")
            }
            Self::RuleSetIntervalOutOfRange { name, max } => {
                format!("规则集 '{name}'：interval 必须在 1..={max} 之间")
            }
            Self::RuleTargetEmpty { ctx } => format!("{ctx}：目标不能为空"),
            Self::RuleTargetInvalid { ctx, target } => format!(
                "{ctx}：目标 '{target}' 未匹配任何节点、策略组、DIRECT 或 REJECT"
            ),
            Self::InvalidDomainKeyword { ctx, value } => {
                format!("{}：无效的 DOMAIN-KEYWORD '{value}'", ctx.render(Locale::Zh))
            }
            Self::RuleSetNotFound { ctx, name } => {
                format!("{ctx}：RULE-SET '{name}' 未匹配任何已声明的规则集")
            }
            Self::FallbackTargetInvalid { target } => format!(
                "fallback 目标 '{target}' 未匹配任何节点、策略组、DIRECT 或 REJECT"
            ),
            Self::FieldTooLong { field, max_bytes } => {
                format!("{field} 长度超过上限（最多 {max_bytes} 字节）")
            }
            Self::FieldControlChars { field } => format!("{field} 包含不允许的控制字符"),
            Self::NameEmpty { ctx } => format!("{} 不能为空", ctx.render(Locale::Zh)),
            Self::NameTooLong { ctx, name, max_chars } => format!(
                "{} '{name}' 长度超过上限（最多 {max_chars} 个字符）",
                ctx.render(Locale::Zh)
            ),
            Self::NameContainsComma { ctx, name } => {
                format!("{} '{name}' 不能包含 ','", ctx.render(Locale::Zh))
            }
            Self::NameReserved { ctx, name } => {
                format!("{} '{name}' 与内置保留名称冲突", ctx.render(Locale::Zh))
            }
            Self::ServerLengthInvalid { ctx } => {
                format!("{}：server 长度必须为 1..=253 个字符", ctx.render(Locale::Zh))
            }
            Self::ServerMustBeBareHost { ctx, value } => format!(
                "{}：server '{value}' 必须是纯主机名或 IP 地址",
                ctx.render(Locale::Zh)
            ),
            Self::ServerInvalidHost { ctx, value } => format!(
                "{}：server '{value}' 不是有效的主机名或 IP 地址",
                ctx.render(Locale::Zh)
            ),
            Self::HostnameInvalidAscii { ctx, host } => {
                format!("{} '{host}' 必须是有效的 ASCII 主机名", ctx.render(Locale::Zh))
            }
            Self::HostnameEdgeDot { ctx, host } => {
                format!("{} '{host}' 不能以 '.' 开头或结尾", ctx.render(Locale::Zh))
            }
            Self::HostnameInvalidLabel { ctx, host } => {
                format!("{} '{host}' 包含无效的 DNS 标签", ctx.render(Locale::Zh))
            }
            Self::HostnameLabelEdgeHyphen { ctx, host } => {
                format!("{} '{host}' 的标签不能以 '-' 开头或结尾", ctx.render(Locale::Zh))
            }
            Self::HostnameDisallowedChars { ctx, host } => {
                format!("{} '{host}' 包含不允许的主机名字符", ctx.render(Locale::Zh))
            }
            Self::UrlInvalid { ctx, url } => {
                format!("{}：无效的 URL '{url}'", ctx.render(Locale::Zh))
            }
            Self::UrlSchemeInvalid { ctx } => {
                format!("{}：URL 必须以 http:// 或 https:// 开头", ctx.render(Locale::Zh))
            }
            Self::UrlInvalidAuthority { ctx, url } => {
                format!("{}：URL '{url}' 的主机部分无效", ctx.render(Locale::Zh))
            }
            Self::UrlUnclosedIpv6 { ctx, url } => {
                format!("{}：URL '{url}' 中的 IPv6 方括号未闭合", ctx.render(Locale::Zh))
            }
            Self::UrlInvalidIpv6 { ctx, url } => {
                format!("{}：URL '{url}' 的 IPv6 主机无效", ctx.render(Locale::Zh))
            }
            Self::UrlInvalidPort { ctx, url } => {
                format!("{}：URL '{url}' 的端口无效", ctx.render(Locale::Zh))
            }
            Self::UrlPortOutOfRange { ctx } => {
                format!("{}：URL 端口必须在 1..=65535 之间", ctx.render(Locale::Zh))
            }
            Self::UrlMissingHost { ctx, url } => {
                format!("{}：URL '{url}' 缺少主机名", ctx.render(Locale::Zh))
            }
            Self::CidrMissingSlash { ctx, value } => {
                format!("{}：'{value}' 必须为 IP/前缀 的 CIDR 格式", ctx.render(Locale::Zh))
            }
            Self::CidrInvalidPrefix { ctx, value } => {
                format!("{}：'{value}' 中的 CIDR 前缀无效", ctx.render(Locale::Zh))
            }
            Self::CidrInvalidV4 { ctx, value } => {
                format!("{}：'{value}' 不是有效的 IPv4 CIDR", ctx.render(Locale::Zh))
            }
            Self::CidrInvalidV6 { ctx, value } => {
                format!("{}：'{value}' 不是有效的 IPv6 CIDR", ctx.render(Locale::Zh))
            }
            Self::CidrInvalid { ctx, value } => {
                format!("{}：'{value}' 不是有效的 IP CIDR", ctx.render(Locale::Zh))
            }
            Self::StrictDomainInvalid { ctx, value } => format!(
                "{}：'{value}' 必须是具体主机名，不能包含通配符或逗号",
                ctx.render(Locale::Zh)
            ),
            Self::GeoipInvalid { ctx, value } => format!(
                "{}：无效的 GEOIP 代码 '{value}'（应为 2 位 ISO 国家/地区代码或 LAN/PRIVATE）",
                ctx.render(Locale::Zh)
            ),
            Self::DomainPatternInvalid { ctx, value } => {
                format!("{}：无效的域名模式 '{value}'", ctx.render(Locale::Zh))
            }
            Self::DomainPatternDisallowedChars { ctx, value } => {
                format!("{}：域名模式 '{value}' 包含不允许的字符", ctx.render(Locale::Zh))
            }
            Self::DomainPatternEmpty { ctx, value } => {
                format!("{}：域名模式 '{value}' 为空或无效", ctx.render(Locale::Zh))
            }
            Self::DomainPatternInvalidLabel { ctx, value } => {
                format!("{}：域名模式 '{value}' 中包含无效标签", ctx.render(Locale::Zh))
            }
            Self::DomainPatternInvalidNamedLabel { ctx, label, value } => format!(
                "{}：域名模式 '{value}' 中的标签 '{label}' 无效",
                ctx.render(Locale::Zh)
            ),
            Self::DomainPatternLabelDisallowedChars { ctx, value } => {
                format!("{}：域名模式 '{value}' 包含不允许的字符", ctx.render(Locale::Zh))
            }
            Self::ClassicalEmpty { ctx } => {
                format!("{}：classical 条目不能为空", ctx.render(Locale::Zh))
            }
            Self::ClassicalInvalidForm { ctx, value } => format!(
                "{}：classical 条目 '{value}' 必须符合 TYPE,VALUE[,no-resolve] 格式",
                ctx.render(Locale::Zh)
            ),
            Self::ClassicalUnsupportedFlag { ctx, flag } => format!(
                "{}：不支持的 classical 标志 '{flag}'（仅支持 no-resolve）",
                ctx.render(Locale::Zh)
            ),
            Self::NoResolveInvalid { ctx, rule_type } => {
                format!("{}：{rule_type} 不支持 no-resolve", ctx.render(Locale::Zh))
            }
            Self::NetworkInvalid { ctx } => {
                format!("{}：NETWORK 必须为 tcp 或 udp", ctx.render(Locale::Zh))
            }
            Self::ClassicalUnsupportedType { ctx, rule_type } => {
                format!("{}：不支持的 classical 规则类型 '{rule_type}'", ctx.render(Locale::Zh))
            }
            Self::PortRangeInvalid { ctx, value } => {
                format!("{}：无效的端口范围 '{value}'", ctx.render(Locale::Zh))
            }
            Self::PortInvalid { ctx, value } => {
                format!("{}：无效的端口 '{value}'", ctx.render(Locale::Zh))
            }
            Self::PortOutOfRange { ctx } => {
                format!("{}：端口必须在 1..=65535 之间", ctx.render(Locale::Zh))
            }
            Self::DependencyCycle(cycle) => {
                format!("检测到依赖循环：{}", cycle.join(" -> "))
            }
        }
    }
}

fn err(kind: ConfigErrorKind) -> ConfigError {
    ConfigError::new(kind)
}

fn deserialize_vec_or_null<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_bool_or_null<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(false))
}

fn deserialize_fallback_or_null<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(|| "DIRECT".to_string()))
}

fn default_fallback() -> String {
    "DIRECT".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedConfig {
    #[serde(default, deserialize_with = "deserialize_vec_or_null")]
    pub nodes: Vec<ConfigNode>,
    #[serde(default, deserialize_with = "deserialize_vec_or_null")]
    pub groups: Vec<ConfigGroup>,
    #[serde(default, deserialize_with = "deserialize_vec_or_null")]
    pub rule_sets: Vec<ConfigRuleSet>,
    #[serde(default, deserialize_with = "deserialize_vec_or_null")]
    pub rules: Vec<ConfigRule>,
    #[serde(
        default = "default_fallback",
        deserialize_with = "deserialize_fallback_or_null"
    )]
    pub fallback: String,
    #[serde(default, deserialize_with = "deserialize_bool_or_null")]
    pub ipv6: bool,
}

impl Default for ManagedConfig {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            groups: Vec::new(),
            rule_sets: Vec::new(),
            rules: Vec::new(),
            fallback: "DIRECT".to_string(),
            ipv6: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigNode {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub node_type: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigGroup {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub group_type: String,
    #[serde(default, deserialize_with = "deserialize_vec_or_null")]
    pub proxies: Vec<String>,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub interval: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigRuleSet {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub behavior: String,
    #[serde(rename = "type", default)]
    pub set_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigRule {
    #[serde(rename = "type", default)]
    pub rule_type: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_resolve: Option<bool>,
}

/// Validate structural limits for persisting a draft via `PUT /admin/api/config`.
/// Incomplete drafts (missing passwords, empty servers/urls, port 0, dangling references,
/// cycles) are allowed so operators can save work in progress; irrelevant optional fields
/// are stripped cleanly.
pub fn sanitize_draft_structure(input: &ManagedConfig) -> Result<ManagedConfig, ConfigError> {
    if input.nodes.len() > MAX_NODES {
        return Err(err(ConfigErrorKind::TooManyNodes(MAX_NODES)));
    }
    if input.groups.len() > MAX_GROUPS {
        return Err(err(ConfigErrorKind::TooManyGroups(MAX_GROUPS)));
    }
    if input.rule_sets.len() > MAX_RULE_SETS {
        return Err(err(ConfigErrorKind::TooManyRuleSets(MAX_RULE_SETS)));
    }
    if input.rules.len() > MAX_RULES {
        return Err(err(ConfigErrorKind::TooManyRules(MAX_RULES)));
    }

    check_draft_str(&input.fallback, "fallback", MAX_FIELD_BYTES)?;
    let fallback = {
        let trimmed = input.fallback.trim();
        if trimmed.is_empty() {
            "DIRECT".to_string()
        } else {
            trimmed.to_string()
        }
    };

    let mut nodes = Vec::with_capacity(input.nodes.len());
    for (idx, n) in input.nodes.iter().enumerate() {
        let ctx = format!("nodes[{idx}]");
        check_draft_str(&n.name, &format!("{ctx}.name"), MAX_FIELD_BYTES)?;
        check_draft_str(&n.node_type, &format!("{ctx}.type"), 32)?;
        check_draft_str(&n.server, &format!("{ctx}.server"), MAX_FIELD_BYTES)?;

        let node_type = n.node_type.trim().to_string();
        if !matches!(node_type.as_str(), "anytls" | "hysteria2" | "socks5") {
            return Err(err(ConfigErrorKind::UnsupportedNodeType { ctx, node_type }));
        }
        if !(0..=65535).contains(&n.port) {
            return Err(err(ConfigErrorKind::DraftPortOutOfRange { ctx }));
        }

        let password = check_opt_secret(&n.password, &format!("{ctx}.password"), MAX_FIELD_BYTES)?;
        let username = check_opt_trimmed(&n.username, &format!("{ctx}.username"), MAX_FIELD_BYTES)?;
        let sni = check_opt_trimmed(&n.sni, &format!("{ctx}.sni"), MAX_FIELD_BYTES)?;
        let dialer_proxy = check_opt_trimmed(
            &n.dialer_proxy,
            &format!("{ctx}.dialerProxy"),
            MAX_FIELD_BYTES,
        )?;

        let is_tls_entry = matches!(node_type.as_str(), "anytls" | "hysteria2");
        nodes.push(ConfigNode {
            name: n.name.trim().to_string(),
            node_type,
            server: n.server.trim().to_string(),
            port: n.port,
            password,
            username: if is_tls_entry { None } else { username },
            sni: if is_tls_entry { sni } else { None },
            udp: n.udp,
            dialer_proxy: if is_tls_entry { None } else { dialer_proxy },
            skip_cert_verify: if is_tls_entry {
                n.skip_cert_verify
            } else {
                None
            },
        });
    }

    let mut groups = Vec::with_capacity(input.groups.len());
    for (idx, g) in input.groups.iter().enumerate() {
        let ctx = format!("groups[{idx}]");
        check_draft_str(&g.name, &format!("{ctx}.name"), MAX_FIELD_BYTES)?;
        check_draft_str(&g.group_type, &format!("{ctx}.type"), 32)?;
        check_draft_str(&g.url, &format!("{ctx}.url"), MAX_URL_BYTES)?;

        let group_type = g.group_type.trim().to_string();
        if !matches!(
            group_type.as_str(),
            "fallback" | "url-test" | "load-balance"
        ) {
            return Err(err(ConfigErrorKind::UnsupportedGroupType { ctx, group_type }));
        }
        if g.proxies.len() > MAX_GROUP_PROXIES {
            return Err(err(ConfigErrorKind::TooManyGroupProxies {
                ctx,
                max: MAX_GROUP_PROXIES,
            }));
        }
        if !(0..=MAX_GROUP_INTERVAL_SECS).contains(&g.interval) {
            return Err(err(ConfigErrorKind::DraftGroupIntervalOutOfRange {
                ctx,
                max: MAX_GROUP_INTERVAL_SECS,
            }));
        }
        let mut proxies = Vec::with_capacity(g.proxies.len());
        for (pidx, m) in g.proxies.iter().enumerate() {
            check_draft_str(m, &format!("{ctx}.proxies[{pidx}]"), MAX_FIELD_BYTES)?;
            proxies.push(m.trim().to_string());
        }
        groups.push(ConfigGroup {
            name: g.name.trim().to_string(),
            group_type,
            proxies,
            url: g.url.trim().to_string(),
            interval: g.interval,
        });
    }

    let mut total_payload_entries = 0usize;
    let mut rule_sets = Vec::with_capacity(input.rule_sets.len());
    for (idx, rs) in input.rule_sets.iter().enumerate() {
        let ctx = format!("ruleSets[{idx}]");
        check_draft_str(&rs.name, &format!("{ctx}.name"), MAX_FIELD_BYTES)?;
        check_draft_str(&rs.behavior, &format!("{ctx}.behavior"), 32)?;
        check_draft_str(&rs.set_type, &format!("{ctx}.type"), 32)?;

        let behavior = rs.behavior.trim().to_string();
        if !matches!(behavior.as_str(), "domain" | "ipcidr" | "classical") {
            return Err(err(ConfigErrorKind::UnsupportedRuleSetBehavior { ctx, behavior }));
        }
        let set_type = rs.set_type.trim().to_string();
        if !matches!(set_type.as_str(), "inline" | "http") {
            return Err(err(ConfigErrorKind::UnsupportedRuleSetType { ctx, set_type }));
        }

        match set_type.as_str() {
            "inline" => {
                let raw_payload = rs.payload.as_deref().unwrap_or(&[]);
                if raw_payload.len() > MAX_RULE_SET_PAYLOAD {
                    return Err(err(ConfigErrorKind::TooManyRuleSetPayload {
                        ctx,
                        max: MAX_RULE_SET_PAYLOAD,
                    }));
                }
                total_payload_entries = total_payload_entries.saturating_add(raw_payload.len());
                if total_payload_entries > MAX_TOTAL_RULE_SET_PAYLOAD {
                    return Err(err(ConfigErrorKind::TooManyTotalRuleSetPayload(
                        MAX_TOTAL_RULE_SET_PAYLOAD,
                    )));
                }
                let mut payload = Vec::with_capacity(raw_payload.len());
                for (pidx, entry) in raw_payload.iter().enumerate() {
                    check_draft_str(entry, &format!("{ctx}.payload[{pidx}]"), MAX_FIELD_BYTES)?;
                    let trimmed = entry.trim();
                    if !trimmed.is_empty() {
                        payload.push(trimmed.to_string());
                    }
                }
                rule_sets.push(ConfigRuleSet {
                    name: rs.name.trim().to_string(),
                    behavior,
                    set_type,
                    payload: Some(payload),
                    url: None,
                    interval: None,
                    format: None,
                });
            }
            "http" => {
                let url = match &rs.url {
                    Some(u) => {
                        check_draft_str(u, &format!("{ctx}.url"), MAX_URL_BYTES)?;
                        Some(u.trim().to_string())
                    }
                    None => None,
                };
                if let Some(iv) = rs.interval {
                    if !(0..=MAX_RULE_SET_INTERVAL_SECS).contains(&iv) {
                        return Err(err(ConfigErrorKind::DraftRuleSetIntervalOutOfRange {
                            ctx,
                            max: MAX_RULE_SET_INTERVAL_SECS,
                        }));
                    }
                }
                let format = match check_opt_trimmed(&rs.format, &format!("{ctx}.format"), 32)? {
                    None => None,
                    Some(f) if matches!(f.as_str(), "yaml" | "text" | "mrs") => Some(f),
                    Some(other) => {
                        return Err(err(ConfigErrorKind::UnsupportedRuleSetFormat {
                            ctx,
                            format: other,
                        }));
                    }
                };
                // Upstream MetaCubeX/mihomo MRS (used by pinned meow-rs v0.29.0) only supports
                // `domain` and `ipcidr` behaviors; reject `classical` and any other combination.
                if format.as_deref() == Some("mrs")
                    && !matches!(behavior.as_str(), "domain" | "ipcidr")
                {
                    return Err(err(ConfigErrorKind::RuleSetMrsUnsupportedBehavior {
                        ctx,
                        behavior,
                    }));
                }
                rule_sets.push(ConfigRuleSet {
                    name: rs.name.trim().to_string(),
                    behavior,
                    set_type,
                    payload: None,
                    url,
                    interval: rs.interval,
                    format,
                });
            }
            _ => unreachable!(),
        }
    }

    let mut rules = Vec::with_capacity(input.rules.len());
    for (idx, r) in input.rules.iter().enumerate() {
        let ctx = format!("rules[{idx}]");
        check_draft_str(&r.rule_type, &format!("{ctx}.type"), 32)?;
        check_draft_str(&r.value, &format!("{ctx}.value"), MAX_FIELD_BYTES)?;
        check_draft_str(&r.target, &format!("{ctx}.target"), MAX_FIELD_BYTES)?;

        let rule_type = r.rule_type.trim().to_string();
        if !matches!(
            rule_type.as_str(),
            "DOMAIN"
                | "DOMAIN-SUFFIX"
                | "DOMAIN-KEYWORD"
                | "IP-CIDR"
                | "IP-CIDR6"
                | "GEOIP"
                | "RULE-SET"
        ) {
            return Err(err(ConfigErrorKind::UnsupportedRuleType { ctx, rule_type }));
        }

        let no_resolve = if r.no_resolve == Some(true)
            && NO_RESOLVE_RULE_TYPES.contains(&rule_type.as_str())
        {
            Some(true)
        } else {
            None
        };

        rules.push(ConfigRule {
            rule_type,
            value: r.value.trim().to_string(),
            target: r.target.trim().to_string(),
            no_resolve,
        });
    }

    Ok(ManagedConfig {
        nodes,
        groups,
        rule_sets,
        rules,
        fallback,
        ipv6: input.ipv6,
    })
}

/// Fully validate a `ManagedConfig` (rejecting incomplete fields, invalid protocols/ports,
/// dangling references, duplicate names, and cycles) and render deterministic plain `meow-rs` YAML.
pub fn validate_and_compile(input: &ManagedConfig) -> Result<String, ConfigError> {
    let normalized = validate_strict(input)?;
    Ok(emit_yaml(&normalized))
}

fn validate_strict(input: &ManagedConfig) -> Result<ManagedConfig, ConfigError> {
    // Reject irrelevant dialerProxy on anytls/hysteria2 explicitly before sanitization strips it.
    for (idx, n) in input.nodes.iter().enumerate() {
        let ty = n.node_type.trim();
        if matches!(ty, "anytls" | "hysteria2")
            && n.dialer_proxy
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            return Err(err(ConfigErrorKind::DialerProxyOnlySocks5 {
                idx,
                name: n.name.trim().to_string(),
            }));
        }
    }

    // Reject `format: mrs` on inline ruleSets explicitly before sanitization strips optional
    // HTTP-only fields.
    for (idx, rs) in input.rule_sets.iter().enumerate() {
        if rs.set_type.trim() == "inline"
            && rs.format.as_deref().is_some_and(|f| f.trim() == "mrs")
        {
            return Err(err(ConfigErrorKind::RuleSetMrsOnlyHttp {
                idx,
                name: rs.name.trim().to_string(),
            }));
        }
    }

    let draft = sanitize_draft_structure(input)?;

    // 1. Validate nodes & collect globally unique proxy/group names.
    let mut adapter_names: HashSet<String> = HashSet::new();
    let mut nodes: Vec<ConfigNode> = Vec::with_capacity(draft.nodes.len());

    for (idx, n) in draft.nodes.into_iter().enumerate() {
        let name = validate_name(&n.name, &ErrorCtx::path(format!("nodes[{idx}].name")))?;
        if !adapter_names.insert(name.clone()) {
            return Err(err(ConfigErrorKind::DuplicateAdapterName(name)));
        }

        let node_ctx = ErrorCtx::Node(name.clone());
        let server = validate_server_host(&n.server, &node_ctx)?;
        if !(1..=65535).contains(&n.port) {
            return Err(err(ConfigErrorKind::NodePortOutOfRange { name }));
        }

        match n.node_type.as_str() {
            "anytls" | "hysteria2" => {
                if n.password.as_deref().is_none_or(str::is_empty) {
                    return Err(err(ConfigErrorKind::NodePasswordRequired {
                        name,
                        node_type: n.node_type,
                    }));
                }
                if let Some(ref sni) = n.sni {
                    validate_hostname(sni, &node_ctx.field("sni"))?;
                }
                nodes.push(ConfigNode {
                    name,
                    node_type: n.node_type,
                    server,
                    port: n.port,
                    password: n.password,
                    username: None,
                    sni: n.sni,
                    udp: n.udp,
                    dialer_proxy: None,
                    skip_cert_verify: n.skip_cert_verify.filter(|&v| v),
                });
            }
            "socks5" => {
                match (&n.username, &n.password) {
                    (Some(_), Some(_)) | (None, None) => {}
                    _ => {
                        return Err(err(ConfigErrorKind::Socks5AuthPairRequired { name }));
                    }
                }
                if let Some(ref dp) = n.dialer_proxy {
                    if dp == &name {
                        return Err(err(ConfigErrorKind::DialerProxySelfReference { name }));
                    }
                    if is_reserved_name(dp) {
                        return Err(err(ConfigErrorKind::DialerProxyNotDeclared {
                            name,
                            dialer_proxy: dp.clone(),
                        }));
                    }
                }
                nodes.push(ConfigNode {
                    name,
                    node_type: n.node_type,
                    server,
                    port: n.port,
                    password: n.password,
                    username: n.username,
                    sni: None,
                    udp: n.udp,
                    dialer_proxy: n.dialer_proxy,
                    skip_cert_verify: None,
                });
            }
            _ => unreachable!(),
        }
    }

    // 2. Validate groups & collect names into the same namespace.
    let mut groups: Vec<ConfigGroup> = Vec::with_capacity(draft.groups.len());
    for (idx, g) in draft.groups.into_iter().enumerate() {
        let name = validate_name(&g.name, &ErrorCtx::path(format!("groups[{idx}].name")))?;
        if !adapter_names.insert(name.clone()) {
            return Err(err(ConfigErrorKind::DuplicateAdapterName(name)));
        }
        if g.proxies.is_empty() {
            return Err(err(ConfigErrorKind::GroupProxiesEmpty { name }));
        }
        let mut seen_members: HashSet<String> = HashSet::new();
        let mut proxies: Vec<String> = Vec::with_capacity(g.proxies.len());
        for (midx, m) in g.proxies.into_iter().enumerate() {
            if m.is_empty() {
                return Err(err(ConfigErrorKind::GroupProxyEmpty { name, idx: midx }));
            }
            if m == name {
                return Err(err(ConfigErrorKind::GroupSelfReference { name }));
            }
            if !seen_members.insert(m.clone()) {
                return Err(err(ConfigErrorKind::GroupDuplicateMember { name, member: m }));
            }
            proxies.push(m);
        }
        let url = validate_http_url(&g.url, &ErrorCtx::Group(name.clone()).field("url"))?;
        if !(1..=MAX_GROUP_INTERVAL_SECS).contains(&g.interval) {
            return Err(err(ConfigErrorKind::GroupIntervalOutOfRange {
                name,
                max: MAX_GROUP_INTERVAL_SECS,
            }));
        }
        groups.push(ConfigGroup {
            name,
            group_type: g.group_type,
            proxies,
            url,
            interval: g.interval,
        });
    }

    // 3. Resolve all dialerProxy and group member references.
    for n in &nodes {
        if let Some(ref dp) = n.dialer_proxy {
            if !adapter_names.contains(dp) {
                return Err(err(ConfigErrorKind::DialerProxyNotFound {
                    name: n.name.clone(),
                    dialer_proxy: dp.clone(),
                }));
            }
        }
    }
    for g in &groups {
        for m in &g.proxies {
            if !adapter_names.contains(m) {
                return Err(err(ConfigErrorKind::GroupMemberNotFound {
                    name: g.name.clone(),
                    member: m.clone(),
                }));
            }
        }
    }

    // 4. Cycle detection across combined node dialerProxy + group membership graph.
    detect_dependency_cycles(&nodes, &groups)?;

    // 5. Validate rule-sets.
    let mut rule_set_names: HashSet<String> = HashSet::new();
    let mut rule_sets: Vec<ConfigRuleSet> = Vec::with_capacity(draft.rule_sets.len());
    for (idx, rs) in draft.rule_sets.into_iter().enumerate() {
        let name = validate_name(&rs.name, &ErrorCtx::path(format!("ruleSets[{idx}].name")))?;
        if !rule_set_names.insert(name.clone()) {
            return Err(err(ConfigErrorKind::DuplicateRuleSetName(name)));
        }
        match rs.set_type.as_str() {
            "inline" => {
                let raw_payload = rs.payload.unwrap_or_default();
                if raw_payload.is_empty() {
                    return Err(err(ConfigErrorKind::InlineRuleSetEmpty { name }));
                }
                let mut payload = Vec::with_capacity(raw_payload.len());
                for (pidx, entry) in raw_payload.iter().enumerate() {
                    let ctx = ErrorCtx::RuleSetPayload {
                        name: name.clone(),
                        idx: pidx,
                    };
                    let clean = match rs.behavior.as_str() {
                        "domain" => validate_domain_pattern(entry, &ctx)?,
                        "ipcidr" => validate_cidr(entry, None, &ctx)?,
                        "classical" => validate_classical_entry(entry, &ctx)?,
                        _ => unreachable!(),
                    };
                    payload.push(clean);
                }
                rule_sets.push(ConfigRuleSet {
                    name,
                    behavior: rs.behavior,
                    set_type: rs.set_type,
                    payload: Some(payload),
                    url: None,
                    interval: None,
                    format: None,
                });
            }
            "http" => {
                let raw_url = rs.url.unwrap_or_default();
                let url =
                    validate_http_url(&raw_url, &ErrorCtx::RuleSet(name.clone()).field("url"))?;
                let interval = match rs.interval {
                    Some(iv) if (1..=MAX_RULE_SET_INTERVAL_SECS).contains(&iv) => Some(iv),
                    Some(_) => {
                        return Err(err(ConfigErrorKind::RuleSetIntervalOutOfRange {
                            name,
                            max: MAX_RULE_SET_INTERVAL_SECS,
                        }));
                    }
                    None => None,
                };
                rule_sets.push(ConfigRuleSet {
                    name,
                    behavior: rs.behavior,
                    set_type: rs.set_type,
                    payload: None,
                    url: Some(url),
                    interval,
                    format: rs.format,
                });
            }
            _ => unreachable!(),
        }
    }

    // 6. Validate rules.
    let mut rules: Vec<ConfigRule> = Vec::with_capacity(draft.rules.len());
    for (idx, r) in draft.rules.into_iter().enumerate() {
        let ctx_str = format!("rules[{idx}]");
        if r.target.is_empty() {
            return Err(err(ConfigErrorKind::RuleTargetEmpty { ctx: ctx_str }));
        }
        if !is_valid_target(&r.target, &adapter_names) {
            return Err(err(ConfigErrorKind::RuleTargetInvalid {
                ctx: ctx_str,
                target: r.target,
            }));
        }
        let ctx = ErrorCtx::path(ctx_str.clone());
        let val = r.value.as_str();
        let (clean_val, clean_no_resolve) = match r.rule_type.as_str() {
            "DOMAIN" | "DOMAIN-SUFFIX" => {
                let v = validate_strict_domain(val, &ctx)?;
                (v, None)
            }
            "DOMAIN-KEYWORD" => {
                if val.is_empty()
                    || val.contains(',')
                    || val.contains("..")
                    || val.chars().any(char::is_whitespace)
                {
                    return Err(err(ConfigErrorKind::InvalidDomainKeyword {
                        ctx,
                        value: val.to_string(),
                    }));
                }
                (val.to_string(), None)
            }
            "IP-CIDR" => {
                let v = validate_cidr(val, Some(false), &ctx)?;
                (v, r.no_resolve.filter(|&b| b))
            }
            "IP-CIDR6" => {
                let v = validate_cidr(val, Some(true), &ctx)?;
                (v, r.no_resolve.filter(|&b| b))
            }
            "GEOIP" => {
                let v = validate_geoip(val, &ctx)?;
                (v, r.no_resolve.filter(|&b| b))
            }
            "RULE-SET" => {
                if val.is_empty() || !rule_set_names.contains(val) {
                    return Err(err(ConfigErrorKind::RuleSetNotFound {
                        ctx: ctx_str,
                        name: val.to_string(),
                    }));
                }
                (val.to_string(), r.no_resolve.filter(|&b| b))
            }
            _ => unreachable!(),
        };
        rules.push(ConfigRule {
            rule_type: r.rule_type,
            value: clean_val,
            target: r.target,
            no_resolve: clean_no_resolve,
        });
    }

    // 7. Validate fallback target.
    if !is_valid_target(&draft.fallback, &adapter_names) {
        return Err(err(ConfigErrorKind::FallbackTargetInvalid {
            target: draft.fallback,
        }));
    }

    Ok(ManagedConfig {
        nodes,
        groups,
        rule_sets,
        rules,
        fallback: draft.fallback,
        ipv6: draft.ipv6,
    })
}

fn is_valid_target(target: &str, adapter_names: &HashSet<String>) -> bool {
    BUILTIN_TARGETS.contains(&target) || adapter_names.contains(target)
}

fn is_reserved_name(name: &str) -> bool {
    RESERVED_NAMES
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

fn has_disallowed_control(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}'))
}

fn check_draft_str(s: &str, field: &str, max_bytes: usize) -> Result<(), ConfigError> {
    if s.len() > max_bytes {
        return Err(err(ConfigErrorKind::FieldTooLong {
            field: field.to_string(),
            max_bytes,
        }));
    }
    if has_disallowed_control(s) {
        return Err(err(ConfigErrorKind::FieldControlChars {
            field: field.to_string(),
        }));
    }
    Ok(())
}

fn check_opt_trimmed(
    opt: &Option<String>,
    field: &str,
    max_bytes: usize,
) -> Result<Option<String>, ConfigError> {
    let Some(raw) = opt else {
        return Ok(None);
    };
    check_draft_str(raw, field, max_bytes)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

fn check_opt_secret(
    opt: &Option<String>,
    field: &str,
    max_bytes: usize,
) -> Result<Option<String>, ConfigError> {
    let Some(raw) = opt else {
        return Ok(None);
    };
    check_draft_str(raw, field, max_bytes)?;
    if raw.is_empty() {
        Ok(None)
    } else {
        Ok(Some(raw.clone()))
    }
}

fn validate_name(raw: &str, ctx: &ErrorCtx) -> Result<String, ConfigError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(err(ConfigErrorKind::NameEmpty { ctx: ctx.clone() }));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(err(ConfigErrorKind::NameTooLong {
            ctx: ctx.clone(),
            name: name.to_string(),
            max_chars: MAX_NAME_CHARS,
        }));
    }
    if name.contains(',') {
        return Err(err(ConfigErrorKind::NameContainsComma {
            ctx: ctx.clone(),
            name: name.to_string(),
        }));
    }
    if is_reserved_name(name) {
        return Err(err(ConfigErrorKind::NameReserved {
            ctx: ctx.clone(),
            name: name.to_string(),
        }));
    }
    Ok(name.to_string())
}

fn validate_server_host(raw: &str, ctx: &ErrorCtx) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 253 {
        return Err(err(ConfigErrorKind::ServerLengthInvalid {
            ctx: ctx.clone(),
        }));
    }
    if s.bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return Err(err(ConfigErrorKind::ServerMustBeBareHost {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    }
    if s.parse::<IpAddr>().is_ok() {
        return Ok(s.to_string());
    }
    if s.contains(':') || s.contains('[') || s.contains(']') || s.contains('"') || s.contains('\'')
    {
        return Err(err(ConfigErrorKind::ServerInvalidHost {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    }
    validate_hostname(s, &ctx.field("server"))?;
    Ok(s.to_string())
}

fn validate_hostname(host: &str, ctx: &ErrorCtx) -> Result<(), ConfigError> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(err(ConfigErrorKind::HostnameInvalidAscii {
            ctx: ctx.clone(),
            host: host.to_string(),
        }));
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err(err(ConfigErrorKind::HostnameEdgeDot {
            ctx: ctx.clone(),
            host: host.to_string(),
        }));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(err(ConfigErrorKind::HostnameInvalidLabel {
                ctx: ctx.clone(),
                host: host.to_string(),
            }));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(err(ConfigErrorKind::HostnameLabelEdgeHyphen {
                ctx: ctx.clone(),
                host: host.to_string(),
            }));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(err(ConfigErrorKind::HostnameDisallowedChars {
                ctx: ctx.clone(),
                host: host.to_string(),
            }));
        }
    }
    Ok(())
}

fn validate_http_url(raw: &str, ctx: &ErrorCtx) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_URL_BYTES || s.chars().any(char::is_whitespace) {
        return Err(err(ConfigErrorKind::UrlInvalid {
            ctx: ctx.clone(),
            url: s.to_string(),
        }));
    }
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .ok_or_else(|| err(ConfigErrorKind::UrlSchemeInvalid { ctx: ctx.clone() }))?;
    let authority = rest.split(&['/', '?', '#'][..]).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(err(ConfigErrorKind::UrlInvalidAuthority {
            ctx: ctx.clone(),
            url: s.to_string(),
        }));
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((v6, after)) = bracketed.split_once(']') else {
            return Err(err(ConfigErrorKind::UrlUnclosedIpv6 {
                ctx: ctx.clone(),
                url: s.to_string(),
            }));
        };
        if v6.parse::<Ipv6Addr>().is_err() {
            return Err(err(ConfigErrorKind::UrlInvalidIpv6 {
                ctx: ctx.clone(),
                url: s.to_string(),
            }));
        }
        if let Some(port_str) = after.strip_prefix(':') {
            let p: u16 = port_str.parse().map_err(|_| {
                err(ConfigErrorKind::UrlInvalidPort {
                    ctx: ctx.clone(),
                    url: s.to_string(),
                })
            })?;
            if p == 0 {
                return Err(err(ConfigErrorKind::UrlPortOutOfRange { ctx: ctx.clone() }));
            }
        } else if !after.is_empty() {
            return Err(err(ConfigErrorKind::UrlInvalidAuthority {
                ctx: ctx.clone(),
                url: s.to_string(),
            }));
        }
        v6
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let p: u16 = port_str.parse().map_err(|_| {
            err(ConfigErrorKind::UrlInvalidPort {
                ctx: ctx.clone(),
                url: s.to_string(),
            })
        })?;
        if p == 0 {
            return Err(err(ConfigErrorKind::UrlPortOutOfRange { ctx: ctx.clone() }));
        }
        h
    } else {
        authority
    };
    if host.is_empty() {
        return Err(err(ConfigErrorKind::UrlMissingHost {
            ctx: ctx.clone(),
            url: s.to_string(),
        }));
    }
    if host.parse::<IpAddr>().is_err() {
        validate_hostname(host, &ctx.field("URL host"))?;
    }
    Ok(s.to_string())
}

fn validate_cidr(raw: &str, expect_v6: Option<bool>, ctx: &ErrorCtx) -> Result<String, ConfigError> {
    let s = raw.trim();
    let Some((ip_str, prefix_str)) = s.split_once('/') else {
        return Err(err(ConfigErrorKind::CidrMissingSlash {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    };
    let prefix: u8 = prefix_str.parse().map_err(|_| {
        err(ConfigErrorKind::CidrInvalidPrefix {
            ctx: ctx.clone(),
            value: s.to_string(),
        })
    })?;
    match expect_v6 {
        Some(false) => {
            if ip_str.parse::<Ipv4Addr>().is_err() || prefix > 32 {
                return Err(err(ConfigErrorKind::CidrInvalidV4 {
                    ctx: ctx.clone(),
                    value: s.to_string(),
                }));
            }
        }
        Some(true) => {
            if ip_str.parse::<Ipv6Addr>().is_err() || prefix > 128 {
                return Err(err(ConfigErrorKind::CidrInvalidV6 {
                    ctx: ctx.clone(),
                    value: s.to_string(),
                }));
            }
        }
        None => match ip_str.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) if prefix <= 32 => {}
            Ok(IpAddr::V6(_)) if prefix <= 128 => {}
            _ => {
                return Err(err(ConfigErrorKind::CidrInvalid {
                    ctx: ctx.clone(),
                    value: s.to_string(),
                }));
            }
        },
    }
    Ok(s.to_string())
}

fn validate_strict_domain(raw: &str, ctx: &ErrorCtx) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty() || s.contains(',') || s.contains('*') || s.contains('+') {
        return Err(err(ConfigErrorKind::StrictDomainInvalid {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    }
    validate_hostname(s, ctx)?;
    Ok(s.to_string())
}

fn validate_geoip(raw: &str, ctx: &ErrorCtx) -> Result<String, ConfigError> {
    let s = raw.trim();
    let upper = s.to_ascii_uppercase();
    let ok = (upper.len() == 2 && upper.bytes().all(|b| b.is_ascii_uppercase()))
        || upper == "LAN"
        || upper == "PRIVATE";
    if !ok {
        return Err(err(ConfigErrorKind::GeoipInvalid {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    }
    Ok(upper)
}

fn validate_domain_pattern(raw: &str, ctx: &ErrorCtx) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 255
        || !s.is_ascii()
        || s.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(err(ConfigErrorKind::DomainPatternInvalid {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    }
    if s.contains(',') || s.contains('/') || s.contains(':') {
        return Err(err(ConfigErrorKind::DomainPatternDisallowedChars {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    }
    let body = s
        .strip_prefix("+.")
        .or_else(|| s.strip_prefix("*."))
        .or_else(|| s.strip_prefix('.'))
        .unwrap_or(s);
    if body.is_empty() || body.starts_with('.') || body.ends_with('.') || body.contains("..") {
        return Err(err(ConfigErrorKind::DomainPatternEmpty {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    }
    for label in body.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(err(ConfigErrorKind::DomainPatternInvalidLabel {
                ctx: ctx.clone(),
                value: s.to_string(),
            }));
        }
        if label == "*" {
            continue;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(err(ConfigErrorKind::DomainPatternInvalidNamedLabel {
                ctx: ctx.clone(),
                label: label.to_string(),
                value: s.to_string(),
            }));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'*')
        {
            return Err(err(ConfigErrorKind::DomainPatternLabelDisallowedChars {
                ctx: ctx.clone(),
                value: s.to_string(),
            }));
        }
    }
    Ok(s.to_string())
}

fn validate_classical_entry(raw: &str, ctx: &ErrorCtx) -> Result<String, ConfigError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(err(ConfigErrorKind::ClassicalEmpty { ctx: ctx.clone() }));
    }
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    if parts.len() < 2 || parts.len() > 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(err(ConfigErrorKind::ClassicalInvalidForm {
            ctx: ctx.clone(),
            value: s.to_string(),
        }));
    }
    let ty = parts[0].to_ascii_uppercase();
    let val = parts[1];
    let flag = parts.get(2).copied();
    if let Some(f) = flag {
        if !f.eq_ignore_ascii_case("no-resolve") {
            return Err(err(ConfigErrorKind::ClassicalUnsupportedFlag {
                ctx: ctx.clone(),
                flag: f.to_string(),
            }));
        }
    }
    let normalized_val = match ty.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" => {
            if flag.is_some() {
                return Err(err(ConfigErrorKind::NoResolveInvalid {
                    ctx: ctx.clone(),
                    rule_type: ty,
                }));
            }
            validate_strict_domain(val, ctx)?
        }
        "DOMAIN-KEYWORD" => {
            if flag.is_some() {
                return Err(err(ConfigErrorKind::NoResolveInvalid {
                    ctx: ctx.clone(),
                    rule_type: ty,
                }));
            }
            if val.contains("..") || val.chars().any(char::is_whitespace) {
                return Err(err(ConfigErrorKind::InvalidDomainKeyword {
                    ctx: ctx.clone(),
                    value: val.to_string(),
                }));
            }
            val.to_string()
        }
        "IP-CIDR" => validate_cidr(val, Some(false), ctx)?,
        "IP-CIDR6" => validate_cidr(val, Some(true), ctx)?,
        "GEOIP" => validate_geoip(val, ctx)?,
        "DST-PORT" | "SRC-PORT" => {
            if flag.is_some() {
                return Err(err(ConfigErrorKind::NoResolveInvalid {
                    ctx: ctx.clone(),
                    rule_type: ty,
                }));
            }
            validate_port_spec(val, ctx)?;
            val.to_string()
        }
        "NETWORK" => {
            if flag.is_some() {
                return Err(err(ConfigErrorKind::NoResolveInvalid {
                    ctx: ctx.clone(),
                    rule_type: ty,
                }));
            }
            let lower = val.to_ascii_lowercase();
            if lower != "tcp" && lower != "udp" {
                return Err(err(ConfigErrorKind::NetworkInvalid { ctx: ctx.clone() }));
            }
            lower
        }
        _ => {
            return Err(err(ConfigErrorKind::ClassicalUnsupportedType {
                ctx: ctx.clone(),
                rule_type: parts[0].to_string(),
            }));
        }
    };

    if flag.is_some() {
        Ok(format!("{ty},{normalized_val},no-resolve"))
    } else {
        Ok(format!("{ty},{normalized_val}"))
    }
}

fn validate_port_spec(val: &str, ctx: &ErrorCtx) -> Result<(), ConfigError> {
    for part in val.split('/') {
        let p = part.trim();
        if let Some((start, end)) = p.split_once('-') {
            let a: u16 = start.parse().map_err(|_| {
                err(ConfigErrorKind::PortRangeInvalid {
                    ctx: ctx.clone(),
                    value: val.to_string(),
                })
            })?;
            let b: u16 = end.parse().map_err(|_| {
                err(ConfigErrorKind::PortRangeInvalid {
                    ctx: ctx.clone(),
                    value: val.to_string(),
                })
            })?;
            if a == 0 || b == 0 || a > b {
                return Err(err(ConfigErrorKind::PortRangeInvalid {
                    ctx: ctx.clone(),
                    value: val.to_string(),
                }));
            }
        } else {
            let port: u16 = p.parse().map_err(|_| {
                err(ConfigErrorKind::PortInvalid {
                    ctx: ctx.clone(),
                    value: val.to_string(),
                })
            })?;
            if port == 0 {
                return Err(err(ConfigErrorKind::PortOutOfRange { ctx: ctx.clone() }));
            }
        }
    }
    Ok(())
}

fn detect_dependency_cycles(
    nodes: &[ConfigNode],
    groups: &[ConfigGroup],
) -> Result<(), ConfigError> {
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut vertices: Vec<&str> = Vec::with_capacity(nodes.len() + groups.len());

    for n in nodes {
        vertices.push(n.name.as_str());
        if let Some(ref dp) = n.dialer_proxy {
            edges.entry(n.name.as_str()).or_default().push(dp.as_str());
        }
    }
    for g in groups {
        vertices.push(g.name.as_str());
        let list = edges.entry(g.name.as_str()).or_default();
        for m in &g.proxies {
            list.push(m.as_str());
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mark {
        Visiting,
        Done,
    }

    let mut marks: HashMap<&str, Mark> = HashMap::with_capacity(vertices.len());
    for &start in &vertices {
        if marks.contains_key(start) {
            continue;
        }
        marks.insert(start, Mark::Visiting);
        let mut stack: Vec<&str> = vec![start];
        let mut progress: Vec<usize> = vec![0];

        while let Some(&node) = stack.last() {
            let idx = progress.last_mut().expect("progress mirrors stack");
            let children = edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
            if *idx < children.len() {
                let child = children[*idx];
                *idx += 1;
                match marks.get(child) {
                    Some(Mark::Visiting) => {
                        let pos = stack
                            .iter()
                            .position(|&v| v == child)
                            .expect("visiting node must be on stack");
                        let cycle: Vec<String> = stack[pos..]
                            .iter()
                            .copied()
                            .chain(std::iter::once(child))
                            .map(str::to_string)
                            .collect();
                        return Err(err(ConfigErrorKind::DependencyCycle(cycle)));
                    }
                    Some(Mark::Done) => {}
                    None => {
                        marks.insert(child, Mark::Visiting);
                        stack.push(child);
                        progress.push(0);
                    }
                }
            } else {
                marks.insert(node, Mark::Done);
                stack.pop();
                progress.pop();
            }
        }
    }

    Ok(())
}

fn emit_yaml(cfg: &ManagedConfig) -> String {
    let mut out = String::new();
    out.push_str("mode: rule\n");
    out.push_str(&format!("ipv6: {}\n", if cfg.ipv6 { "true" } else { "false" }));

    // Plain DNS config matching Apple FFI (`meow_patch_config` pins listen/store-fake-ip/fake-ip-range).
    out.push_str("dns:\n");
    out.push_str("  enable: true\n");
    out.push_str("  enhanced-mode: fake-ip\n");
    out.push_str("  fake-ip-range: 28.0.0.0/8\n");
    out.push_str("  nameserver:\n");
    out.push_str("    - 119.29.29.29\n");
    out.push_str("    - 223.5.5.5\n");

    if !cfg.nodes.is_empty() {
        out.push_str("proxies:\n");
        for n in &cfg.nodes {
            out.push_str(&format!("  - name: {}\n", yaml_safe_scalar(&n.name)));
            out.push_str(&format!("    type: {}\n", n.node_type));
            out.push_str(&format!("    server: {}\n", yaml_safe_scalar(&n.server)));
            out.push_str(&format!("    port: {}\n", n.port));
            if let Some(ref u) = n.username {
                out.push_str(&format!("    username: {}\n", yaml_double_quote(u)));
            }
            if let Some(ref pw) = n.password {
                out.push_str(&format!("    password: {}\n", yaml_double_quote(pw)));
            }
            if let Some(ref sni) = n.sni {
                out.push_str(&format!("    sni: {}\n", yaml_safe_scalar(sni)));
            }
            if n.skip_cert_verify == Some(true) {
                out.push_str("    skip-cert-verify: true\n");
            }
            if let Some(udp) = n.udp {
                out.push_str(&format!("    udp: {}\n", if udp { "true" } else { "false" }));
            }
            if let Some(ref dp) = n.dialer_proxy {
                out.push_str(&format!("    dialer-proxy: {}\n", yaml_safe_scalar(dp)));
            }
        }
    }

    if !cfg.groups.is_empty() {
        out.push_str("proxy-groups:\n");
        for g in &cfg.groups {
            out.push_str(&format!("  - name: {}\n", yaml_safe_scalar(&g.name)));
            out.push_str(&format!("    type: {}\n", g.group_type));
            out.push_str("    proxies:\n");
            for m in &g.proxies {
                out.push_str(&format!("      - {}\n", yaml_safe_scalar(m)));
            }
            out.push_str(&format!("    url: {}\n", yaml_double_quote(&g.url)));
            out.push_str(&format!("    interval: {}\n", g.interval));
            out.push_str("    lazy: false\n");
        }
    }

    if !cfg.rule_sets.is_empty() {
        out.push_str("rule-providers:\n");
        for rs in &cfg.rule_sets {
            out.push_str(&format!("  {}:\n", yaml_safe_scalar(&rs.name)));
            out.push_str(&format!("    type: {}\n", rs.set_type));
            out.push_str(&format!("    behavior: {}\n", rs.behavior));
            match rs.set_type.as_str() {
                "inline" => {
                    if let Some(ref payload) = rs.payload {
                        out.push_str("    payload:\n");
                        for item in payload {
                            out.push_str(&format!("      - {}\n", yaml_double_quote(item)));
                        }
                    }
                }
                "http" => {
                    if let Some(ref fmt) = rs.format {
                        out.push_str(&format!("    format: {fmt}\n"));
                    }
                    if let Some(ref url) = rs.url {
                        out.push_str(&format!("    url: {}\n", yaml_double_quote(url)));
                    }
                    if let Some(iv) = rs.interval {
                        out.push_str(&format!("    interval: {iv}\n"));
                    }
                }
                _ => {}
            }
        }
    }

    out.push_str("rules:\n");
    for r in &cfg.rules {
        let line = if r.no_resolve == Some(true) {
            format!("{},{},{},no-resolve", r.rule_type, r.value, r.target)
        } else {
            format!("{},{},{}", r.rule_type, r.value, r.target)
        };
        out.push_str(&format!("  - {}\n", yaml_safe_rule_line(&line)));
    }
    let final_match = format!("MATCH,{}", cfg.fallback);
    out.push_str(&format!("  - {}\n", yaml_safe_rule_line(&final_match)));

    out
}

fn yaml_double_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_yaml_reserved_scalar(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "~" | "null"
            | "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | "y"
            | "n"
            | ".inf"
            | "-.inf"
            | "+.inf"
            | ".nan"
    )
}

fn looks_numeric(s: &str) -> bool {
    if s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    lower.starts_with("0x") || lower.starts_with("0o") || lower.starts_with("0b")
}

fn yaml_safe_scalar(s: &str) -> String {
    if s.is_empty() || is_yaml_reserved_scalar(s) || looks_numeric(s) {
        return yaml_double_quote(s);
    }
    let bytes = s.as_bytes();
    if bytes[0].is_ascii_whitespace()
        || bytes[bytes.len() - 1].is_ascii_whitespace()
        || matches!(
            bytes[0],
            b'-' | b'?'
                | b':'
                | b'!'
                | b'&'
                | b'*'
                | b'#'
                | b'|'
                | b'>'
                | b'\''
                | b'"'
                | b'%'
                | b'@'
                | b'`'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b','
                | b'+'
        )
    {
        return yaml_double_quote(s);
    }
    if s.contains(": ")
        || s.contains(" #")
        || s.chars().any(|c| {
            matches!(
                c,
                ':' | '#'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ','
                    | '"'
                    | '\''
                    | '\\'
                    | '`'
                    | '&'
                    | '*'
                    | '!'
                    | '|'
                    | '>'
                    | '%'
                    | '@'
            ) || c.is_control()
        })
    {
        return yaml_double_quote(s);
    }
    s.to_string()
}

fn yaml_safe_rule_line(line: &str) -> String {
    if line.is_empty()
        || line.contains(':')
        || line.contains('"')
        || line.contains('\'')
        || line.contains('\\')
        || line.contains('#')
        || line.contains('[')
        || line.contains(']')
        || line.contains('{')
        || line.contains('}')
        || line.starts_with('-')
        || line.starts_with('?')
        || line.starts_with('&')
        || line.starts_with('*')
        || line.starts_with('!')
        || line.starts_with('@')
        || line.starts_with('%')
    {
        yaml_double_quote(line)
    } else {
        line.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_full_config() -> ManagedConfig {
        ManagedConfig {
            nodes: vec![
                ConfigNode {
                    name: "entry-a".into(),
                    node_type: "anytls".into(),
                    server: "entry-a.example.com".into(),
                    port: 443,
                    password: Some("000123456".into()),
                    username: None,
                    sni: Some("entry-a.example.com".into()),
                    udp: Some(true),
                    dialer_proxy: None,
                    skip_cert_verify: Some(false),
                },
                ConfigNode {
                    name: "entry-b".into(),
                    node_type: "hysteria2".into(),
                    server: "entry-b.example.com".into(),
                    port: 8443,
                    password: Some("hy2:pass#1".into()),
                    username: None,
                    sni: Some("entry-b.example.com".into()),
                    udp: Some(true),
                    dialer_proxy: None,
                    skip_cert_verify: Some(true),
                },
                ConfigNode {
                    name: "exit".into(),
                    node_type: "socks5".into(),
                    server: "exit.example.com".into(),
                    port: 1080,
                    password: Some("s5-pass".into()),
                    username: Some("s5-user".into()),
                    sni: None,
                    udp: Some(true),
                    dialer_proxy: Some("entry".into()),
                    skip_cert_verify: None,
                },
            ],
            groups: vec![
                ConfigGroup {
                    name: "entry".into(),
                    group_type: "fallback".into(),
                    proxies: vec!["entry-a".into(), "entry-b".into()],
                    url: "https://probe.example.com/generate_204".into(),
                    interval: 60,
                },
                ConfigGroup {
                    name: "fast".into(),
                    group_type: "url-test".into(),
                    proxies: vec!["entry-a".into(), "entry-b".into()],
                    url: "https://probe.example.com/generate_204".into(),
                    interval: 120,
                },
                ConfigGroup {
                    name: "lb".into(),
                    group_type: "load-balance".into(),
                    proxies: vec!["entry".into(), "fast".into()],
                    url: "https://probe.example.com/generate_204".into(),
                    interval: 180,
                },
            ],
            rule_sets: vec![
                ConfigRuleSet {
                    name: "ai-services".into(),
                    behavior: "domain".into(),
                    set_type: "inline".into(),
                    payload: Some(vec!["+.example.org".into(), "api.example.net".into()]),
                    url: None,
                    interval: None,
                    format: None,
                },
                ConfigRuleSet {
                    name: "corp-cidrs".into(),
                    behavior: "ipcidr".into(),
                    set_type: "inline".into(),
                    payload: Some(vec!["192.0.2.0/24".into(), "2001:db8::/32".into()]),
                    url: None,
                    interval: None,
                    format: None,
                },
                ConfigRuleSet {
                    name: "mixed-rules".into(),
                    behavior: "classical".into(),
                    set_type: "inline".into(),
                    payload: Some(vec![
                        "DOMAIN-SUFFIX,service.example.com".into(),
                        "IP-CIDR,198.51.100.0/24,no-resolve".into(),
                    ]),
                    url: None,
                    interval: None,
                    format: None,
                },
                ConfigRuleSet {
                    name: "remote-domains".into(),
                    behavior: "domain".into(),
                    set_type: "http".into(),
                    payload: None,
                    url: Some("https://rules.example.com/domains.txt".into()),
                    interval: Some(86400),
                    format: Some("text".into()),
                },
            ],
            rules: vec![
                ConfigRule {
                    rule_type: "DOMAIN".into(),
                    value: "control.example.com".into(),
                    target: "DIRECT".into(),
                    no_resolve: None,
                },
                ConfigRule {
                    rule_type: "DOMAIN-SUFFIX".into(),
                    value: "corp.example.com".into(),
                    target: "exit".into(),
                    no_resolve: None,
                },
                ConfigRule {
                    rule_type: "DOMAIN-KEYWORD".into(),
                    value: "internal".into(),
                    target: "DIRECT".into(),
                    no_resolve: None,
                },
                ConfigRule {
                    rule_type: "IP-CIDR".into(),
                    value: "10.0.0.0/8".into(),
                    target: "DIRECT".into(),
                    no_resolve: Some(true),
                },
                ConfigRule {
                    rule_type: "IP-CIDR6".into(),
                    value: "fd00::/8".into(),
                    target: "REJECT".into(),
                    no_resolve: Some(true),
                },
                ConfigRule {
                    rule_type: "GEOIP".into(),
                    value: "cn".into(),
                    target: "DIRECT".into(),
                    no_resolve: Some(true),
                },
                ConfigRule {
                    rule_type: "RULE-SET".into(),
                    value: "ai-services".into(),
                    target: "exit".into(),
                    no_resolve: None,
                },
                ConfigRule {
                    rule_type: "RULE-SET".into(),
                    value: "remote-domains".into(),
                    target: "lb".into(),
                    no_resolve: Some(true),
                },
            ],
            fallback: "DIRECT".into(),
            ipv6: true,
        }
    }

    #[test]
    fn compiles_full_config_deterministically_with_dns_and_automatic_match() {
        let cfg = sample_full_config();
        let yaml1 = validate_and_compile(&cfg).expect("valid config must compile");
        let yaml2 = validate_and_compile(&cfg).expect("deterministic recompile");
        assert_eq!(yaml1, yaml2);
        assert!(!yaml1.contains("strict:"));
        assert!(yaml1.contains("mode: rule\nipv6: true\n"));
        assert!(yaml1.contains("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 28.0.0.0/8\n"));
        assert!(yaml1.contains("password: \"000123456\""));
        assert!(yaml1.contains("password: \"hy2:pass#1\""));
        assert!(yaml1.contains("dialer-proxy: entry"));
        assert!(yaml1.contains("skip-cert-verify: true"));
        assert!(yaml1.contains("format: text"));
        assert!(yaml1.contains("lazy: false"));
        assert!(yaml1.contains("\"IP-CIDR6,fd00::/8,REJECT,no-resolve\""));
        assert!(yaml1.contains("GEOIP,CN,DIRECT,no-resolve"));
        assert!(yaml1.ends_with("  - MATCH,DIRECT\n"));
    }

    #[test]
    fn draft_sanitization_allows_incomplete_wip_but_enforces_structural_limits() {
        let incomplete = ManagedConfig {
            nodes: vec![ConfigNode {
                name: String::new(),
                node_type: "anytls".into(),
                server: String::new(),
                port: 0,
                password: None,
                username: Some("ignored".into()),
                sni: None,
                udp: None,
                dialer_proxy: Some("ignored".into()),
                skip_cert_verify: None,
            }],
            groups: vec![ConfigGroup {
                name: "wip".into(),
                group_type: "fallback".into(),
                proxies: vec![],
                url: String::new(),
                interval: 0,
            }],
            rule_sets: vec![ConfigRuleSet {
                name: "wip-set".into(),
                behavior: "domain".into(),
                set_type: "inline".into(),
                payload: Some(vec![]),
                url: Some("https://ignored".into()),
                interval: Some(300),
                format: Some("yaml".into()),
            }],
            rules: vec![ConfigRule {
                rule_type: "DOMAIN".into(),
                value: String::new(),
                target: "nonexistent".into(),
                no_resolve: Some(true),
            }],
            fallback: "DIRECT".into(),
            ipv6: false,
        };

        let sanitized = sanitize_draft_structure(&incomplete).expect("incomplete draft allowed");
        assert!(sanitized.nodes[0].username.is_none());
        assert!(sanitized.nodes[0].dialer_proxy.is_none());
        assert!(sanitized.rule_sets[0].url.is_none());
        assert!(sanitized.rule_sets[0].interval.is_none());
        assert!(sanitized.rules[0].no_resolve.is_none());

        // Strict compile must reject the incomplete draft.
        assert!(validate_and_compile(&incomplete).is_err());

        // Disallowed group type `select` must be rejected even at draft structure level.
        let mut bad_select = ManagedConfig::default();
        bad_select.groups.push(ConfigGroup {
            name: "g".into(),
            group_type: "select".into(),
            proxies: vec![],
            url: String::new(),
            interval: 60,
        });
        assert!(sanitize_draft_structure(&bad_select).is_err());
    }

    #[test]
    fn rejects_cycles_dangling_refs_and_invalid_protocols() {
        // Cross-graph cycle: exit --dialerProxy--> entry --member--> exit
        let mut cyclic = ManagedConfig::default();
        cyclic.nodes.push(ConfigNode {
            name: "exit".into(),
            node_type: "socks5".into(),
            server: "127.0.0.1".into(),
            port: 1080,
            password: None,
            username: None,
            sni: None,
            udp: None,
            dialer_proxy: Some("entry".into()),
            skip_cert_verify: None,
        });
        cyclic.groups.push(ConfigGroup {
            name: "entry".into(),
            group_type: "fallback".into(),
            proxies: vec!["exit".into()],
            url: "https://probe.example.com/204".into(),
            interval: 30,
        });
        assert!(validate_and_compile(&cyclic).is_err());

        // Dialer-proxy on anytls rejected
        let mut bad_dialer = sample_full_config();
        bad_dialer.nodes[0].dialer_proxy = Some("exit".into());
        assert!(validate_and_compile(&bad_dialer).is_err());

        // Dangling fallback rejected
        let bad_fallback = ManagedConfig {
            fallback: "missing-node".into(),
            ..Default::default()
        };
        assert!(validate_and_compile(&bad_fallback).is_err());

        // Dangling rule-set rejected
        let mut bad_rs = sample_full_config();
        bad_rs.rules[6].value = "missing-set".into();
        assert!(validate_and_compile(&bad_rs).is_err());
    }

    #[test]
    fn mrs_rule_sets_support_http_domain_and_ipcidr_and_reject_invalid_combos() {
        let http_rs = |name: &str, behavior: &str, format: Option<&str>, interval: Option<i64>| {
            ConfigRuleSet {
                name: name.into(),
                behavior: behavior.into(),
                set_type: "http".into(),
                payload: None,
                url: Some(format!("https://rules.example.com/{name}.mrs")),
                interval,
                format: format.map(str::to_string),
            }
        };

        // 1. Valid http + mrs (domain / ipcidr) plus legacy omitted/yaml/text formats.
        let cfg = ManagedConfig {
            rule_sets: vec![
                http_rs("geo-domain", "domain", Some(" mrs "), Some(86_400)),
                http_rs("geo-ip", "ipcidr", Some("mrs"), None),
                http_rs("legacy-classic", "classical", None, Some(3_600)),
                http_rs("blank-fmt-classic", "classical", Some("   "), None),
                http_rs("yaml-classic", "classical", Some("yaml"), None),
                http_rs("text-classic", "classical", Some("text"), None),
            ],
            rules: vec![
                ConfigRule {
                    rule_type: "RULE-SET".into(),
                    value: "geo-domain".into(),
                    target: "DIRECT".into(),
                    no_resolve: None,
                },
                ConfigRule {
                    rule_type: "RULE-SET".into(),
                    value: "geo-ip".into(),
                    target: "DIRECT".into(),
                    no_resolve: Some(true),
                },
            ],
            ..Default::default()
        };

        let sanitized = sanitize_draft_structure(&cfg).expect("valid mrs draft allowed");
        assert_eq!(sanitized.rule_sets[0].format.as_deref(), Some("mrs"));
        assert_eq!(sanitized.rule_sets[1].format.as_deref(), Some("mrs"));
        assert_eq!(sanitized.rule_sets[2].format, None);
        assert_eq!(sanitized.rule_sets[3].format, None);

        let yaml1 = validate_and_compile(&cfg).expect("valid mrs config must compile");
        let yaml2 = validate_and_compile(&cfg).expect("deterministic recompile");
        assert_eq!(yaml1, yaml2);
        assert!(yaml1.contains(
            "  geo-domain:\n    type: http\n    behavior: domain\n    format: mrs\n    url: \"https://rules.example.com/geo-domain.mrs\"\n    interval: 86400\n"
        ));
        assert!(yaml1.contains(
            "  geo-ip:\n    type: http\n    behavior: ipcidr\n    format: mrs\n    url: \"https://rules.example.com/geo-ip.mrs\"\n"
        ));
        assert!(yaml1.contains(
            "  legacy-classic:\n    type: http\n    behavior: classical\n    url: \"https://rules.example.com/legacy-classic.mrs\"\n    interval: 3600\n"
        ));
        assert!(yaml1.contains("  - RULE-SET,geo-ip,DIRECT,no-resolve\n"));

        // 2. Incomplete WIP http + mrs draft is still allowed on save, rejected on strict compile.
        let wip_mrs = ManagedConfig {
            rule_sets: vec![ConfigRuleSet {
                name: String::new(),
                behavior: "domain".into(),
                set_type: "http".into(),
                payload: Some(vec!["ignored".into()]),
                url: Some(String::new()),
                interval: Some(0),
                format: Some("mrs".into()),
            }],
            ..Default::default()
        };
        let sanitized_wip = sanitize_draft_structure(&wip_mrs).expect("wip mrs draft allowed");
        assert_eq!(sanitized_wip.rule_sets[0].format.as_deref(), Some("mrs"));
        assert!(sanitized_wip.rule_sets[0].payload.is_none());
        assert!(validate_and_compile(&wip_mrs).is_err());

        // 3. http + mrs + classical rejected in both draft sanitization and strict compile.
        let bad_classical = ManagedConfig {
            rule_sets: vec![http_rs("bad-classic", "classical", Some("mrs"), Some(3600))],
            ..Default::default()
        };
        let err_draft = sanitize_draft_structure(&bad_classical).unwrap_err();
        let err_strict = validate_and_compile(&bad_classical).unwrap_err();
        assert_eq!(err_draft, err_strict);
        assert_eq!(
            err_draft.localize(Locale::En),
            "ruleSets[0].format 'mrs' does not support behavior 'classical' (expected domain or ipcidr)"
        );
        assert_eq!(
            err_draft.localize(Locale::Zh),
            "ruleSets[0].format 'mrs' 不支持行为 'classical'（仅支持 domain 或 ipcidr）"
        );

        // 4. Unknown and non-lowercase formats rejected with updated localized message.
        for bad_fmt in ["MRS", "json", "dat"] {
            let bad = ManagedConfig {
                rule_sets: vec![http_rs("bad-fmt", "domain", Some(bad_fmt), Some(3600))],
                ..Default::default()
            };
            let e = sanitize_draft_structure(&bad).unwrap_err();
            assert_eq!(
                e.localize(Locale::En),
                format!("ruleSets[0].format '{bad_fmt}' is unsupported (expected yaml, text, or mrs)")
            );
            assert_eq!(
                e.localize(Locale::Zh),
                format!("ruleSets[0].format 不支持格式 '{bad_fmt}'（仅支持 yaml、text 或 mrs）")
            );
        }

        // 5. inline + mrs is stripped on draft sanitization (matching inline optional-field
        // behavior), but explicitly rejected on strict compile.
        let inline_mrs = ManagedConfig {
            rule_sets: vec![ConfigRuleSet {
                name: "inline-bad".into(),
                behavior: "domain".into(),
                set_type: "inline".into(),
                payload: Some(vec!["example.com".into()]),
                url: None,
                interval: None,
                format: Some("mrs".into()),
            }],
            ..Default::default()
        };
        let sanitized_inline = sanitize_draft_structure(&inline_mrs).expect("inline draft strips format");
        assert!(sanitized_inline.rule_sets[0].format.is_none());
        let err_inline = validate_and_compile(&inline_mrs).unwrap_err();
        assert_eq!(
            err_inline.localize(Locale::En),
            "ruleSets[0] 'inline-bad': format 'mrs' is only supported on http ruleSets"
        );
        assert_eq!(
            err_inline.localize(Locale::Zh),
            "规则集 ruleSets[0] 'inline-bad'：format 'mrs' 仅支持 http 规则集"
        );

        // 6. Legacy JSON without `format` deserializes and compiles cleanly without emitting format.
        let legacy_json = r#"{
            "nodes": [],
            "groups": [],
            "ruleSets": [{
                "name": "old-http",
                "behavior": "domain",
                "type": "http",
                "url": "https://rules.example.com/old.yaml",
                "interval": 3600
            }],
            "rules": [],
            "fallback": "DIRECT"
        }"#;
        let legacy: ManagedConfig = serde_json::from_str(legacy_json).expect("legacy json parses");
        assert_eq!(legacy.rule_sets[0].format, None);
        let legacy_yaml = validate_and_compile(&legacy).expect("legacy json compiles");
        assert!(!legacy_yaml.contains("format:"));
    }
}
