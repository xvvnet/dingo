//! Restricted, allowlist-based configuration conversion for signed Dingo YAML.
//!
//! The engine runs inside privileged hosts (the `LocalSystem` Windows service
//! `DingoService.exe`, the Android `VpnService` process). Incoming YAML is
//! therefore treated as an untrusted privileged boundary:
//! - Input size, collection cardinalities, and scalar lengths are strictly
//!   bounded before constructing runtime objects.
//! - Host-facing listeners (`port`, `socks-port`, `mixed-port`, `tproxy-port`,
//!   `listeners`, `external-controller`, `dns.listen`), on-disk state stores
//!   (`store-fake-ip`, `logbook`, `traffic-ledger`), and upstream `tun:`
//!   directives are stripped/overridden so the YAML can never bind host ports,
//!   change global proxy/DNS settings, or alter the fixed `"Dingo"` TUN device.
//! - File-reading, archive-downloading, and command-executing features
//!   (`external-ui*`, `geodata`, `geox-url`, `proxy-providers`, `subscriptions`,
//!   `sub-rules`, `rule-providers` of `type: file` or with `path:`, and proxy
//!   keys like `plugin`, `plugin-opts`, `ca`, `certificate`, `private-key`,
//!   `interface-name`, `routing-mark`, `ech-opts`) are hard-rejected.
//! - Error messages never echo raw YAML contents or proxy credentials.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::Ipv4Net;
use meow_config::raw::{
    HostsValue, RawConfig, RawDns, RawFallbackFilter, RawHosts, RawLogbook, RawNameserverPolicy,
    RawNspValue, RawProxyGroup, RawRuleProvider, RawTrafficLedger, StringOrList,
};
use meow_dns::upstream::{HostOrIp, NameServerEntry, NameServerUrl};
use url::{Host, Url};

/// Maximum accepted YAML payload size (4 MiB, matching IPC & config verifier).
pub const MAX_YAML_BYTES: usize = 4 * 1024 * 1024;

pub const MAX_PROXIES: usize = 512;
pub const MAX_GROUPS: usize = 128;
pub const MAX_GROUP_PROXIES: usize = 512;
pub const MAX_RULE_PROVIDERS: usize = 128;
pub const MAX_RULES: usize = 8192;
pub const MAX_INLINE_PROVIDER_PAYLOAD: usize = 16_384;
pub const MAX_TOTAL_INLINE_PAYLOAD: usize = 65_536;
pub const MAX_DNS_SERVERS: usize = 16;
pub const MAX_DNS_POLICY_ENTRIES: usize = 128;
pub const MAX_FAKE_IP_FILTER: usize = 1024;
pub const MAX_HOSTS_ENTRIES: usize = 1024;
pub const MAX_FALLBACK_FILTER_ENTRIES: usize = 256;

pub const MAX_NAME_CHARS: usize = 128;
pub const MAX_FIELD_BYTES: usize = 512;
pub const MAX_URL_BYTES: usize = 2048;
pub const MIN_GROUP_INTERVAL_SECS: u64 = 10;
pub const MAX_GROUP_INTERVAL_SECS: u64 = 86_400;
pub const MIN_RULE_PROVIDER_INTERVAL_SECS: u64 = 60;
pub const MAX_RULE_PROVIDER_INTERVAL_SECS: u64 = 2_592_000;
pub const DEFAULT_TCP_CONNECT_TIMEOUT_SECS: u64 = 15;
pub const MAX_TCP_CONNECT_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_TCP_IDLE_TIMEOUT_SECS: u64 = meow_common::tcp_opts::DEFAULT_TCP_IDLE_TIMEOUT_SECS;
pub const MIN_TCP_IDLE_TIMEOUT_SECS: u64 = 30;
pub const MAX_TCP_IDLE_TIMEOUT_SECS: u64 = 86_400;

/// Default Fake-IP IPv4 CIDR matching Dingo's `server/src/config_compiler.rs`.
pub const DEFAULT_FAKE_IP_RANGE: &str = "28.0.0.0/8";

/// Default fallback public DNS servers matching `server/src/config_compiler.rs`.
const DEFAULT_NAMESERVERS: &[&str] = &["119.29.29.29", "223.5.5.5"];

const ALLOWED_PROXY_TYPES: &[&str] = &[
    "anytls",
    "hysteria2",
    "socks5",
    "http",
    "direct",
    "reject",
    "reject-drop",
    "pass",
    "trojan",
    "vless",
    "vmess",
    "ss",
];

const BUILTIN_PROXY_TYPES: &[&str] = &["direct", "reject", "reject-drop", "pass"];

/// Proxy-level keys forbidden at the privileged service boundary:
/// - `plugin`, `plugin-opts`: can execute external SIP003 commands or read cert files.
/// - `ca`, `ca-path`, `certificate`, `private-key`, `cert`, `key`: read local/UNC paths.
/// - `interface-name`, `routing-mark`: would bypass outbound anti-loop binding.
/// - `ech-opts`: triggers unauthenticated DoH pre-resolution during config parse.
const FORBIDDEN_PROXY_KEYS: &[&str] = &[
    "plugin",
    "plugin-opts",
    "ca",
    "ca-path",
    "certificate",
    "private-key",
    "cert",
    "key",
    "interface-name",
    "routing-mark",
    "ech-opts",
];

const ALLOWED_GROUP_TYPES: &[&str] = &["select", "url-test", "fallback", "load-balance", "relay"];

const ALLOWED_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-REGEX",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-SUFFIX",
    "IP-ASN",
    "GEOIP",
    "DST-PORT",
    "SRC-PORT",
    "NETWORK",
    "RULE-SET",
    "MATCH",
    "FINAL",
    "AND",
    "OR",
    "NOT",
];

/// Validated, sandboxed configuration ready for `meow_config::build_config`
/// or `rebuild_from_raw_runtime` + `parse_dns_from_raw`.
#[derive(Debug, Clone)]
pub struct SanitizedConfig {
    pub raw: RawConfig,
    pub ipv6: bool,
    pub fake_ip_range: Ipv4Net,
}

/// Parse and sanitize an untrusted Dingo YAML document into a restricted
/// [`SanitizedConfig`] safe to execute inside `LocalSystem`.
pub fn sanitize_dingo_yaml(yaml: &str) -> Result<SanitizedConfig, String> {
    if yaml.is_empty() {
        return Err("configuration YAML is empty".to_string());
    }
    if yaml.len() > MAX_YAML_BYTES {
        return Err(format!(
            "configuration YAML exceeds maximum size ({MAX_YAML_BYTES} bytes)"
        ));
    }
    if yaml.as_bytes().contains(&0) {
        return Err("configuration YAML contains NUL bytes".to_string());
    }

    let cleaned = yaml.strip_prefix('\u{feff}').unwrap_or(yaml);
    if cleaned.trim().is_empty() {
        return Err("configuration YAML is empty".to_string());
    }

    // Parse with meow's strict serde-saphyr backend. Never echo raw YAML lines
    // or credential fragments in the returned error.
    let parsed = meow_config::parse_raw_yaml(cleaned)
        .map_err(|_| "configuration YAML failed syntax or schema parsing".to_string())?;

    sanitize_raw_config(parsed)
}

fn sanitize_raw_config(src: RawConfig) -> Result<SanitizedConfig, String> {
    // Hard-reject privileged-boundary hazards that legitimate Dingo configs
    // must never specify.
    if src.tproxy_port.is_some_and(|p| p != 0) {
        return Err("tproxy-port is not permitted".to_string());
    }
    if src.listeners.as_ref().is_some_and(|l| !l.is_empty()) {
        return Err("custom listeners are not permitted".to_string());
    }
    if src.external_ui.is_some() || src.external_ui_name.is_some() || src.external_ui_url.is_some()
    {
        return Err("external-ui directives are not permitted".to_string());
    }
    if src.geodata.is_some() || src.geox_url.is_some() {
        return Err("geodata and geox-url overrides are not permitted".to_string());
    }
    if src.proxy_providers.as_ref().is_some_and(|m| !m.is_empty()) {
        return Err("proxy-providers are not permitted".to_string());
    }
    if src.subscriptions.as_ref().is_some_and(|s| !s.is_empty()) {
        return Err("subscriptions are not permitted".to_string());
    }
    if src.sub_rules.as_ref().is_some_and(|m| !m.is_empty()) {
        return Err("sub-rules are not permitted".to_string());
    }

    let mode = match src.mode.as_deref().map(str::trim) {
        None | Some("") => "rule".to_string(),
        Some(m) => match m.to_ascii_lowercase().as_str() {
            "rule" => "rule".to_string(),
            "global" => "global".to_string(),
            "direct" => "direct".to_string(),
            _ => return Err("unsupported tunnel mode".to_string()),
        },
    };

    let ipv6 = src.ipv6.unwrap_or(false);

    let tcp_connect_timeout = Some(
        src.tcp_connect_timeout
            .unwrap_or(DEFAULT_TCP_CONNECT_TIMEOUT_SECS)
            .clamp(1, MAX_TCP_CONNECT_TIMEOUT_SECS),
    );
    let tcp_idle_timeout = Some(match src.tcp_idle_timeout {
        None => DEFAULT_TCP_IDLE_TIMEOUT_SECS,
        Some(0) => 0,
        Some(secs) => secs.clamp(MIN_TCP_IDLE_TIMEOUT_SECS, MAX_TCP_IDLE_TIMEOUT_SECS),
    });

    let proxies = sanitize_proxies(src.proxies)?;
    let proxy_groups = sanitize_proxy_groups(src.proxy_groups)?;
    let (rule_providers, provider_names) = sanitize_rule_providers(src.rule_providers)?;
    let rules = sanitize_rules(src.rules, &provider_names)?;
    let hosts = sanitize_hosts(src.hosts)?;
    let (dns, fake_ip_range) = sanitize_dns(src.dns, &provider_names)?;

    // Construct a fresh RawConfig exclusively from validated allowlisted fields.
    // All local listeners, REST controller, upstream tun:, logbook, traffic-ledger,
    // and on-disk fake-ip persistence are force-disabled.
    let raw = RawConfig {
        port: None,
        socks_port: None,
        mixed_port: None,
        allow_lan: Some(false),
        bind_address: Some("127.0.0.1".to_string()),
        mode: Some(mode),
        log_level: Some("info".to_string()),
        ipv6: Some(ipv6),
        external_controller: None,
        external_ui: None,
        external_ui_name: None,
        external_ui_url: None,
        secret: None,
        dns: Some(dns),
        proxies: Some(proxies),
        proxy_groups: (!proxy_groups.is_empty()).then_some(proxy_groups),
        proxy_providers: None,
        rules: Some(rules),
        rule_providers: (!rule_providers.is_empty()).then_some(rule_providers),
        sub_rules: None,
        subscriptions: None,
        strict: Some(false),
        tproxy_port: None,
        tproxy_sni: None,
        routing_mark: None,
        tcp_connect_timeout,
        connection_notes: Some(true),
        logbook: Some(RawLogbook {
            enable: Some(false),
            ..RawLogbook::default()
        }),
        traffic_ledger: Some(RawTrafficLedger {
            enable: Some(false),
            hosts: Some(false),
            apps: Some(false),
            ..RawTrafficLedger::default()
        }),
        hosts,
        sniffer: None,
        listeners: None,
        authentication: None,
        skip_auth_prefixes: None,
        geodata: None,
        geox_url: None,
        tun: None,
        max_connections: None,
        tcp_keepalive: None,
        tcp_keepalive_idle: None,
        tcp_keepalive_interval: None,
        tcp_keepalive_probes: None,
        tcp_idle_timeout,
        firewall: None,
        udp: None,
        udp_timeout: None,
        keep_alive_idle: None,
        keep_alive_interval: None,
        disable_keep_alive: None,
        // Every field upstream adds later (controller TLS/CORS/pipe, listener
        // tuning, ...) stays unset: this struct is built from scratch so a new
        // upstream key can never be enabled by signed YAML without an explicit
        // allowlist edit here.
        ..RawConfig::default()
    };

    Ok(SanitizedConfig {
        raw,
        ipv6,
        fake_ip_range,
    })
}

fn sanitize_proxies(
    raw: Option<Vec<HashMap<String, serde_json::Value>>>,
) -> Result<Vec<HashMap<String, serde_json::Value>>, String> {
    let Some(list) = raw else {
        return Ok(Vec::new());
    };
    if list.len() > MAX_PROXIES {
        return Err(format!("proxies count exceeds maximum ({MAX_PROXIES})"));
    }

    let mut out = Vec::with_capacity(list.len());
    for (idx, mut map) in list.into_iter().enumerate() {
        for key in map.keys() {
            let lower = key.to_ascii_lowercase();
            if FORBIDDEN_PROXY_KEYS.contains(&lower.as_str()) {
                return Err(format!("proxies[{idx}] contains forbidden key '{lower}'"));
            }
        }

        let name = map
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("proxies[{idx}] is missing a valid name"))?;
        validate_identifier(name, &format!("proxies[{idx}].name"))?;

        let proxy_type = map
            .get("type")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("proxies[{idx}] is missing a valid type"))?;
        if !ALLOWED_PROXY_TYPES.contains(&proxy_type.as_str()) {
            return Err(format!(
                "proxies[{idx}] uses unsupported proxy type '{proxy_type}'"
            ));
        }

        if !BUILTIN_PROXY_TYPES.contains(&proxy_type.as_str()) {
            let server = map
                .get("server")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("proxies[{idx}] is missing a valid server"))?;
            if server.len() > 253
                || server
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(format!("proxies[{idx}] has an invalid server host"));
            }

            let port = map
                .get("port")
                .and_then(serde_json::Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("proxies[{idx}] has an invalid port"))?;
            map.insert("port".to_string(), serde_json::Value::from(port));
        }

        // Reject control characters in any top-level string scalar except we
        // avoid printing values to prevent secret leakage.
        for (k, v) in &map {
            if let Some(s) = v.as_str()
                && (s.len() > MAX_URL_BYTES || s.chars().any(char::is_control))
            {
                return Err(format!(
                    "proxies[{idx}].{k} exceeds length limit or contains control characters"
                ));
            }
        }

        map.insert("type".to_string(), serde_json::Value::String(proxy_type));
        out.push(map);
    }

    Ok(out)
}

fn sanitize_proxy_groups(raw: Option<Vec<RawProxyGroup>>) -> Result<Vec<RawProxyGroup>, String> {
    let Some(list) = raw else {
        return Ok(Vec::new());
    };
    if list.len() > MAX_GROUPS {
        return Err(format!("proxy-groups count exceeds maximum ({MAX_GROUPS})"));
    }

    let mut out = Vec::with_capacity(list.len());
    for (idx, mut group) in list.into_iter().enumerate() {
        validate_identifier(&group.name, &format!("proxy-groups[{idx}].name"))?;
        let gtype = group.group_type.trim().to_ascii_lowercase();
        if !ALLOWED_GROUP_TYPES.contains(&gtype.as_str()) {
            return Err(format!(
                "proxy-groups[{idx}] uses unsupported group type '{gtype}'"
            ));
        }
        group.group_type = gtype;

        if group.use_providers.as_ref().is_some_and(|v| !v.is_empty()) {
            return Err(format!(
                "proxy-groups[{idx}] references disallowed proxy-providers"
            ));
        }
        group.use_providers = None;
        group.include_all = None;
        group.include_all_providers = None;
        group.icon = None;

        if let Some(ref proxies) = group.proxies {
            if proxies.len() > MAX_GROUP_PROXIES {
                return Err(format!(
                    "proxy-groups[{idx}].proxies exceeds maximum ({MAX_GROUP_PROXIES})"
                ));
            }
            for member in proxies {
                validate_identifier(member, &format!("proxy-groups[{idx}].proxies"))?;
            }
        }

        if let Some(ref url) = group.url {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                validate_remote_http_url(trimmed, &format!("proxy-groups[{idx}].url"))?;
                group.url = Some(trimmed.to_string());
            } else {
                group.url = None;
            }
        }

        group.interval = match group.interval {
            None | Some(0) => None,
            Some(iv) => Some(iv.clamp(MIN_GROUP_INTERVAL_SECS, MAX_GROUP_INTERVAL_SECS)),
        };

        out.push(group);
    }

    Ok(out)
}

fn sanitize_rule_providers(
    raw: Option<HashMap<String, RawRuleProvider>>,
) -> Result<(HashMap<String, RawRuleProvider>, HashSet<String>), String> {
    let Some(map) = raw else {
        return Ok((HashMap::new(), HashSet::new()));
    };
    if map.len() > MAX_RULE_PROVIDERS {
        return Err(format!(
            "rule-providers count exceeds maximum ({MAX_RULE_PROVIDERS})"
        ));
    }

    let mut total_inline = 0usize;
    let mut out = HashMap::with_capacity(map.len());
    let mut names = HashSet::with_capacity(map.len());

    for (name, provider) in map {
        validate_provider_name(&name)?;
        if provider.path.is_some() {
            return Err(format!(
                "rule-provider '{name}': explicit filesystem path is not permitted"
            ));
        }

        let ptype = provider.provider_type.trim().to_ascii_lowercase();
        let behavior = provider.behavior.trim().to_ascii_lowercase();
        if !matches!(behavior.as_str(), "domain" | "ipcidr" | "classical") {
            return Err(format!(
                "rule-provider '{name}' has unsupported behavior '{behavior}'"
            ));
        }

        let sanitized = match ptype.as_str() {
            "inline" => {
                if provider.url.is_some() || provider.interval.is_some() {
                    return Err(format!(
                        "rule-provider '{name}': inline provider must not specify url or interval"
                    ));
                }
                let payload = provider.payload.unwrap_or_default();
                if payload.len() > MAX_INLINE_PROVIDER_PAYLOAD {
                    return Err(format!(
                        "rule-provider '{name}' payload exceeds maximum ({MAX_INLINE_PROVIDER_PAYLOAD})"
                    ));
                }
                total_inline = total_inline.saturating_add(payload.len());
                if total_inline > MAX_TOTAL_INLINE_PAYLOAD {
                    return Err(format!(
                        "total inline rule-provider entries exceed maximum ({MAX_TOTAL_INLINE_PAYLOAD})"
                    ));
                }
                let mut sanitized_payload = Vec::with_capacity(payload.len());
                for item in payload {
                    if item.len() > MAX_FIELD_BYTES || item.chars().any(char::is_control) {
                        return Err(format!(
                            "rule-provider '{name}' contains invalid payload entry"
                        ));
                    }
                    if behavior == "classical" {
                        let normalized = validate_and_normalize_rule_line(
                            item.trim(),
                            RulePosition::ClassicalInline,
                            &format!("rule-provider '{name}'"),
                        )?;
                        sanitized_payload.push(normalized);
                    } else {
                        sanitized_payload.push(item);
                    }
                }
                RawRuleProvider {
                    provider_type: "inline".to_string(),
                    behavior,
                    format: None,
                    url: None,
                    path: None,
                    interval: None,
                    proxy: None,
                    header: None,
                    payload: Some(sanitized_payload),
                    extra: BTreeMap::new(),
                }
            }
            "http" => {
                let raw_url = provider
                    .url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("rule-provider '{name}' is missing url"))?;
                validate_remote_http_url(raw_url, &format!("rule-provider '{name}'.url"))?;

                let format = match provider.format.as_deref().map(str::trim) {
                    None | Some("") => None,
                    Some(f) => {
                        let lower = f.to_ascii_lowercase();
                        if !matches!(lower.as_str(), "yaml" | "text" | "mrs") {
                            return Err(format!(
                                "rule-provider '{name}' has unsupported format '{lower}'"
                            ));
                        }
                        Some(lower)
                    }
                };

                let interval = match provider.interval {
                    None | Some(0) => None,
                    Some(iv) => Some(iv.clamp(
                        MIN_RULE_PROVIDER_INTERVAL_SECS,
                        MAX_RULE_PROVIDER_INTERVAL_SECS,
                    )),
                };

                let proxy = match provider.proxy.as_deref().map(str::trim) {
                    None | Some("") => None,
                    Some(p) => {
                        validate_identifier(p, &format!("rule-provider '{name}'.proxy"))?;
                        Some(p.to_string())
                    }
                };

                let header = sanitize_headers(provider.header, &name)?;

                RawRuleProvider {
                    provider_type: "http".to_string(),
                    behavior,
                    format,
                    url: Some(raw_url.to_string()),
                    path: None,
                    interval,
                    proxy,
                    header,
                    payload: None,
                    extra: BTreeMap::new(),
                }
            }
            "file" => {
                return Err(format!(
                    "rule-provider '{name}': file rule-providers are not permitted"
                ));
            }
            other => {
                return Err(format!(
                    "rule-provider '{name}' has unsupported type '{other}'"
                ));
            }
        };

        names.insert(name.clone());
        out.insert(name, sanitized);
    }

    Ok((out, names))
}

fn sanitize_headers(
    raw: Option<HashMap<String, StringOrList>>,
    ctx: &str,
) -> Result<Option<HashMap<String, StringOrList>>, String> {
    let Some(map) = raw else {
        return Ok(None);
    };
    if map.len() > 16 {
        return Err(format!("rule-provider '{ctx}' has too many HTTP headers"));
    }
    for (k, v) in &map {
        if k.is_empty()
            || k.len() > 128
            || k.bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b':')
        {
            return Err(format!("rule-provider '{ctx}' has invalid HTTP header name"));
        }
        let check_val = |s: &str| {
            if s.len() > MAX_FIELD_BYTES || s.chars().any(char::is_control) {
                Err(format!(
                    "rule-provider '{ctx}' has invalid HTTP header value"
                ))
            } else {
                Ok(())
            }
        };
        match v {
            StringOrList::Single(s) => check_val(s)?,
            StringOrList::List(vs) => {
                if vs.len() > 8 {
                    return Err(format!(
                        "rule-provider '{ctx}' has too many values for one header"
                    ));
                }
                for s in vs {
                    check_val(s)?;
                }
            }
        }
    }
    Ok(Some(map))
}

fn sanitize_rules(
    raw: Option<Vec<String>>,
    provider_names: &HashSet<String>,
) -> Result<Vec<String>, String> {
    let Some(rules) = raw else {
        return Ok(vec!["MATCH,DIRECT".to_string()]);
    };
    if rules.len() > MAX_RULES {
        return Err(format!("rules count exceeds maximum ({MAX_RULES})"));
    }

    let mut out = Vec::with_capacity(rules.len().max(1));
    for (idx, line) in rules.into_iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_FIELD_BYTES || trimmed.chars().any(char::is_control) {
            return Err(format!("rules[{idx}] exceeds limit or contains control chars"));
        }
        let normalized = validate_and_normalize_rule_line(
            trimmed,
            RulePosition::TopLevel,
            &format!("rules[{idx}]"),
        )?;

        // Ensure RULE-SET references an inline/http provider declared in this config,
        // and never enables the `,src` source-axis flag (which would turn IP-ASN /
        // GEOIP / IP-CIDR sets into SRC-* matchers).
        let parts: Vec<&str> = normalized.split(',').map(str::trim).collect();
        if let (Some(rtype), Some(payload)) = (parts.first(), parts.get(1))
            && rtype.eq_ignore_ascii_case("RULE-SET")
        {
            let set_name = *payload;
            if !provider_names.contains(set_name) {
                return Err(format!(
                    "rules[{idx}] references undeclared RULE-SET '{set_name}'"
                ));
            }
            if parts
                .iter()
                .skip(3)
                .any(|flag| flag.eq_ignore_ascii_case("src"))
            {
                return Err(format!(
                    "rules[{idx}]: RULE-SET 'src' flag is not permitted"
                ));
            }
        }
        out.push(normalized);
    }

    if out.is_empty() {
        out.push("MATCH,DIRECT".to_string());
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RulePosition {
    TopLevel,
    ClassicalInline,
}

fn validate_and_normalize_rule_line(
    line: &str,
    position: RulePosition,
    ctx: &str,
) -> Result<String, String> {
    let rule_type = line
        .split(',')
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_uppercase();
    if !ALLOWED_RULE_TYPES.contains(&rule_type.as_str()) {
        return Err(format!("{ctx}: rule type '{rule_type}' is not permitted"));
    }
    if rule_type == "IP-ASN" {
        return validate_ip_asn_rule(line, position, ctx);
    }
    // For compound rules (AND/OR/NOT), reject embedded forbidden rule types
    // such as PROCESS-NAME, PROCESS-PATH, UID, SUB-RULE, GEOSITE, IP-ASN.
    if matches!(rule_type.as_str(), "AND" | "OR" | "NOT") {
        let upper = line.to_ascii_uppercase();
        for forbidden in [
            "PROCESS-NAME",
            "PROCESS-PATH",
            "UID,",
            "SUB-RULE",
            "GEOSITE",
            "SRC-IP-ASN",
            "IP-ASN",
            "SRC-GEOIP",
            "IN-USER",
            "IN-NAME",
            "IN-TYPE",
        ] {
            if upper.contains(forbidden) {
                return Err(format!(
                    "{ctx}: compound rule contains disallowed matcher '{forbidden}'"
                ));
            }
        }
    }
    Ok(line.to_string())
}

fn parse_positive_asn(raw: &str, ctx: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{ctx}: IP-ASN value must be a positive integer"));
    }
    let asn: u32 = trimmed
        .parse()
        .map_err(|_| format!("{ctx}: IP-ASN value is out of range"))?;
    if asn == 0 {
        return Err(format!("{ctx}: IP-ASN value must be greater than 0"));
    }
    Ok(asn)
}

fn parse_ip_asn_flags(flags: &[&str], ctx: &str) -> Result<bool, String> {
    if flags.iter().any(|f| f.eq_ignore_ascii_case("src")) {
        return Err(format!(
            "{ctx}: IP-ASN 'src' flag (SRC-IP-ASN) is not permitted"
        ));
    }
    match flags {
        [] => Ok(false),
        [flag] if flag.eq_ignore_ascii_case("no-resolve") => Ok(true),
        _ => Err(format!(
            "{ctx}: IP-ASN only permits the 'no-resolve' flag"
        )),
    }
}

fn validate_ip_asn_rule(
    line: &str,
    position: RulePosition,
    ctx: &str,
) -> Result<String, String> {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    match position {
        RulePosition::TopLevel => {
            if parts.len() < 3 {
                return Err(format!(
                    "{ctx}: IP-ASN rule requires format IP-ASN,<asn>,<target>[,no-resolve]"
                ));
            }
            let asn = parse_positive_asn(parts[1], ctx)?;
            let target = parts[2];
            validate_identifier(target, &format!("{ctx}.target"))?;
            let no_resolve = parse_ip_asn_flags(&parts[3..], ctx)?;
            if no_resolve {
                Ok(format!("IP-ASN,{asn},{target},no-resolve"))
            } else {
                Ok(format!("IP-ASN,{asn},{target}"))
            }
        }
        RulePosition::ClassicalInline => {
            if parts.len() < 2 {
                return Err(format!(
                    "{ctx}: classical IP-ASN entry requires format IP-ASN,<asn>[,no-resolve]"
                ));
            }
            let asn = parse_positive_asn(parts[1], ctx)?;
            let no_resolve = parse_ip_asn_flags(&parts[2..], ctx)?;
            if no_resolve {
                Ok(format!("IP-ASN,{asn},no-resolve"))
            } else {
                Ok(format!("IP-ASN,{asn}"))
            }
        }
    }
}

fn sanitize_hosts(raw: Option<RawHosts>) -> Result<Option<RawHosts>, String> {
    let Some(hosts) = raw else {
        return Ok(None);
    };
    if hosts.len() > MAX_HOSTS_ENTRIES {
        return Err(format!("hosts count exceeds maximum ({MAX_HOSTS_ENTRIES})"));
    }
    for (k, v) in &hosts {
        if k.is_empty() || k.len() > MAX_FIELD_BYTES || k.chars().any(char::is_control) {
            return Err("hosts contains an invalid key".to_string());
        }
        let check_val = |s: &str| {
            if s.is_empty() || s.len() > MAX_FIELD_BYTES || s.chars().any(char::is_control) {
                Err("hosts contains an invalid value".to_string())
            } else {
                Ok(())
            }
        };
        match v {
            HostsValue::One(s) => check_val(s)?,
            HostsValue::Many(vs) => {
                if vs.len() > 16 {
                    return Err("hosts entry has too many addresses".to_string());
                }
                for s in vs {
                    check_val(s)?;
                }
            }
        }
    }
    Ok(Some(hosts))
}

fn sanitize_dns(
    raw: Option<RawDns>,
    provider_names: &HashSet<String>,
) -> Result<(RawDns, Ipv4Net), String> {
    let src = raw.unwrap_or_else(|| RawDns {
        enable: Some(true),
        enhanced_mode: Some("fake-ip".to_string()),
        fake_ip_range: Some(DEFAULT_FAKE_IP_RANGE.to_string()),
        store_fake_ip: Some(false),
        use_hosts: Some(true),
        use_system_hosts: Some(true),
        ..empty_raw_dns()
    });

    let fake_ip_str = src
        .fake_ip_range
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_FAKE_IP_RANGE);
    let fake_ip_range = validate_fake_ip_range(fake_ip_str)?;

    let nameserver = match src.nameserver {
        Some(list) if !list.is_empty() => validate_nameserver_list(list, "dns.nameserver")?,
        _ => DEFAULT_NAMESERVERS.iter().map(|s| (*s).to_string()).collect(),
    };
    let default_nameserver = match src.default_nameserver {
        Some(list) if !list.is_empty() => {
            Some(validate_nameserver_list(list, "dns.default-nameserver")?)
        }
        _ => None,
    };
    let fallback = match src.fallback {
        Some(list) if !list.is_empty() => Some(validate_nameserver_list(list, "dns.fallback")?),
        _ => None,
    };
    let proxy_server_nameserver = match src.proxy_server_nameserver {
        Some(list) if !list.is_empty() => Some(validate_nameserver_list(
            list,
            "dns.proxy-server-nameserver",
        )?),
        _ => None,
    };
    let direct_nameserver = match src.direct_nameserver {
        Some(list) if !list.is_empty() => {
            Some(validate_nameserver_list(list, "dns.direct-nameserver")?)
        }
        _ => None,
    };

    let fake_ip_filter_mode = match src.fake_ip_filter_mode.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(m) => match m.to_ascii_lowercase().as_str() {
            "blacklist" => Some("blacklist".to_string()),
            "whitelist" => Some("whitelist".to_string()),
            _ => return Err("dns.fake-ip-filter-mode must be blacklist or whitelist".to_string()),
        },
    };

    let fake_ip_filter = match src.fake_ip_filter {
        Some(list) => {
            if list.len() > MAX_FAKE_IP_FILTER {
                return Err(format!(
                    "dns.fake-ip-filter exceeds maximum ({MAX_FAKE_IP_FILTER})"
                ));
            }
            let mut clean = Vec::with_capacity(list.len());
            for item in list {
                let t = item.trim();
                if t.is_empty() {
                    continue;
                }
                if t.len() > 256 || t.chars().any(char::is_control) {
                    return Err("dns.fake-ip-filter contains invalid pattern".to_string());
                }
                clean.push(t.to_string());
            }
            (!clean.is_empty()).then_some(clean)
        }
        None => None,
    };

    let nameserver_policy = sanitize_nameserver_policy(src.nameserver_policy, provider_names)?;
    let fallback_filter = sanitize_fallback_filter(src.fallback_filter)?;

    Ok((
        RawDns {
            enable: Some(true),
            // Never open a host UDP/TCP DNS listener socket; all DNS is
            // answered in-TUN on the Dingo TUN device (Wintun / Android fd).
            listen: None,
            // Dingo always operates in Fake-IP mode for domain-rule fidelity.
            enhanced_mode: Some("fake-ip".to_string()),
            fake_ip_range: Some(fake_ip_range.to_string()),
            fake_ip_filter_mode,
            // Never write fake-ip snapshots to disk from LocalSystem.
            store_fake_ip: Some(false),
            default_nameserver,
            nameserver: Some(nameserver),
            fallback,
            proxy_server_nameserver,
            direct_nameserver,
            direct_nameserver_follow_policy: src.direct_nameserver_follow_policy,
            fake_ip_filter,
            use_hosts: Some(src.use_hosts.unwrap_or(true)),
            use_system_hosts: Some(src.use_system_hosts.unwrap_or(true)),
            nameserver_policy,
            fallback_filter,
            // Explicitly disabled upstream DNS features (allowlist, not
            // passthrough): `nftset` drives host netlink, `respect-rules` and
            // `response-rules` add rule-routed/forged DNS paths, the policy
            // variants and `prefer-h3` are not part of the Dingo contract, and
            // `fake-ip-range6` would widen the fake pool beyond the signed
            // IPv4 range this boundary validates.
            ..empty_raw_dns()
        },
        fake_ip_range,
    ))
}

/// A `RawDns` with every field unset. `RawDns` has no `Default`, and spelling
/// every upstream field at each construction site would silently drift when
/// upstream adds one; unset == feature off for every field.
fn empty_raw_dns() -> RawDns {
    RawDns {
        enable: None,
        nftset: None,
        listen: None,
        enhanced_mode: None,
        fake_ip_range: None,
        fake_ip_range6: None,
        fake_ip_filter_mode: None,
        store_fake_ip: None,
        default_nameserver: None,
        nameserver: None,
        fallback: None,
        proxy_server_nameserver: None,
        proxy_server_nameserver_policy: None,
        direct_nameserver: None,
        direct_nameserver_follow_policy: None,
        respect_rules: None,
        fake_ip_filter: None,
        use_hosts: None,
        use_system_hosts: None,
        nameserver_policy: None,
        response_rules: None,
        nameserver_policy_exclusive: None,
        fallback_filter: None,
        prefer_h3: None,
        extra: BTreeMap::new(),
    }
}

fn sanitize_nameserver_policy(
    raw: Option<RawNameserverPolicy>,
    provider_names: &HashSet<String>,
) -> Result<Option<RawNameserverPolicy>, String> {
    let Some(map) = raw else {
        return Ok(None);
    };
    if map.len() > MAX_DNS_POLICY_ENTRIES {
        return Err(format!(
            "dns.nameserver-policy exceeds maximum ({MAX_DNS_POLICY_ENTRIES})"
        ));
    }

    let mut out = RawNameserverPolicy::with_capacity(map.len());
    for (key, val) in map {
        let trimmed_key = key.trim();
        if trimmed_key.is_empty()
            || trimmed_key.len() > MAX_FIELD_BYTES
            || trimmed_key.chars().any(char::is_control)
        {
            return Err("dns.nameserver-policy contains invalid key".to_string());
        }
        for segment in trimmed_key.split(',') {
            let seg = segment.trim();
            let lower = seg.to_ascii_lowercase();
            if lower.starts_with("geosite:") {
                return Err(
                    "dns.nameserver-policy geosite matchers are not permitted".to_string()
                );
            }
            if let Some(rs_name) = lower.strip_prefix("rule-set:") {
                let raw_name = seg["rule-set:".len()..].trim();
                if rs_name.is_empty() || !provider_names.contains(raw_name) {
                    return Err(format!(
                        "dns.nameserver-policy references undeclared rule-set '{raw_name}'"
                    ));
                }
            }
        }

        let urls: Vec<String> = match val {
            RawNspValue::One(s) => vec![s],
            RawNspValue::Many(vs) => vs,
        };
        let validated = validate_nameserver_list(urls, "dns.nameserver-policy")?;
        out.insert(trimmed_key.to_string(), RawNspValue::Many(validated));
    }

    Ok((!out.is_empty()).then_some(out))
}

fn sanitize_fallback_filter(
    raw: Option<RawFallbackFilter>,
) -> Result<Option<RawFallbackFilter>, String> {
    let Some(filter) = raw else {
        return Ok(None);
    };
    if let Some(ref ipcidr) = filter.ipcidr {
        if ipcidr.len() > MAX_FALLBACK_FILTER_ENTRIES {
            return Err("dns.fallback-filter.ipcidr exceeds maximum".to_string());
        }
        for entry in ipcidr {
            if entry.trim().parse::<ipnet::IpNet>().is_err() {
                return Err("dns.fallback-filter.ipcidr contains invalid CIDR".to_string());
            }
        }
    }
    if let Some(ref domain) = filter.domain {
        if domain.len() > MAX_FALLBACK_FILTER_ENTRIES {
            return Err("dns.fallback-filter.domain exceeds maximum".to_string());
        }
        for entry in domain {
            if entry.len() > 256 || entry.chars().any(char::is_control) {
                return Err("dns.fallback-filter.domain contains invalid pattern".to_string());
            }
        }
    }

    // Never allow fallback-filter GeoIP to trigger geodata lookups/downloads.
    Ok(Some(RawFallbackFilter {
        geoip: Some(false),
        geoip_code: None,
        ipcidr: filter.ipcidr,
        domain: filter.domain,
        extra: BTreeMap::new(),
    }))
}

fn validate_fake_ip_range(raw: &str) -> Result<Ipv4Net, String> {
    let net: Ipv4Net = raw
        .parse()
        .map_err(|_| "dns.fake-ip-range must be a valid IPv4 CIDR".to_string())?;
    if !(8..=24).contains(&net.prefix_len()) {
        return Err("dns.fake-ip-range prefix length must be between /8 and /24".to_string());
    }
    let ip = net.network();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return Err("dns.fake-ip-range uses a reserved/non-routable range".to_string());
    }
    // Prevent overlapping loopback 127.0.0.0/8 or unspecified 0.0.0.0/8.
    let loopback: Ipv4Net = "127.0.0.0/8".parse().expect("static CIDR");
    let unspec: Ipv4Net = "0.0.0.0/8".parse().expect("static CIDR");
    if net.contains(&loopback.network())
        || loopback.contains(&ip)
        || net.contains(&unspec.network())
        || unspec.contains(&ip)
    {
        return Err("dns.fake-ip-range must not overlap 0.0.0.0/8 or 127.0.0.0/8".to_string());
    }
    // Our fixed TUN interface owns 198.18.0.1/30 (with peer DNS at 198.18.0.2).
    // meow-dns reserves `.0..=.3` of the fake-ip range, so 198.18.0.0/<prefix>
    // (such as 198.18.0.1/16) is safe, whereas a broader supernet like
    // 198.16.0.0/14 would hand out 198.18.0.1/.2 as fake IPs.
    let tun_v4 = crate::routing::DINGO_TUN_IPV4;
    let overlaps_tun = net.contains(&tun_v4.addr())
        || net.contains(&crate::routing::DINGO_TUN_DNS_V4)
        || tun_v4.contains(&ip);
    if overlaps_tun && ip != tun_v4.network() {
        return Err(
            "dns.fake-ip-range must not overlap the Dingo TUN address block except when rooted at 198.18.0.0"
                .to_string(),
        );
    }
    Ok(net)
}

fn validate_nameserver_list(list: Vec<String>, ctx: &str) -> Result<Vec<String>, String> {
    if list.len() > MAX_DNS_SERVERS {
        return Err(format!("{ctx} exceeds maximum ({MAX_DNS_SERVERS})"));
    }
    let mut out = Vec::with_capacity(list.len());
    for raw in list {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_FIELD_BYTES || trimmed.chars().any(char::is_control)
        {
            return Err(format!("{ctx} contains invalid nameserver entry"));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower == "system" || lower.starts_with("dhcp://") || lower.starts_with("system://") {
            return Err(format!(
                "{ctx} must not use system/dhcp nameservers (would loop through TUN)"
            ));
        }

        let entry = NameServerEntry::parse(trimmed)
            .map_err(|_| format!("{ctx} contains unparseable nameserver"))?;
        match &entry.url {
            NameServerUrl::Udp { addr, .. }
            | NameServerUrl::Tcp { addr, .. }
            | NameServerUrl::Tls { addr, .. }
            | NameServerUrl::Https { addr, .. } => {
                reject_loopback_or_unspec_host_or_ip(addr, ctx)?;
            }
            NameServerUrl::RCode { .. } => {}
            _ => {
                return Err(format!("{ctx} uses an unsupported nameserver transport"));
            }
        }
        out.push(trimmed.to_string());
    }
    if out.is_empty() {
        return Err(format!("{ctx} cannot be empty"));
    }
    Ok(out)
}

fn reject_loopback_or_unspec_host_or_ip(addr: &HostOrIp, ctx: &str) -> Result<(), String> {
    match addr {
        HostOrIp::Ip(ip) => {
            if ip.to_canonical().is_loopback() || ip.is_unspecified() {
                return Err(format!(
                    "{ctx} must not target loopback or unspecified addresses"
                ));
            }
            // Also block our own fixed TUN IPv4 /30 (198.18.0.0/30) and IPv6 /126
            // so a nameserver can never dial back into the TUN DNS peer.
            if let IpAddr::V4(v4) = ip.to_canonical() {
                let tun_v4 = crate::routing::DINGO_TUN_IPV4;
                if tun_v4.contains(&v4) {
                    return Err(format!("{ctx} must not target the Dingo TUN subnet"));
                }
            }
            if let IpAddr::V6(v6) = ip {
                let tun_v6 = crate::routing::DINGO_TUN_IPV6;
                if tun_v6.contains(v6) {
                    return Err(format!("{ctx} must not target the Dingo TUN IPv6 subnet"));
                }
            }
        }
        HostOrIp::Host(h) => {
            let lower = h.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower == "system"
            {
                return Err(format!("{ctx} must not target localhost"));
            }
        }
    }
    Ok(())
}

fn validate_remote_http_url(raw: &str, ctx: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_URL_BYTES || raw.chars().any(char::is_control) {
        return Err(format!("{ctx} is empty, too long, or has control chars"));
    }
    let parsed = Url::parse(raw).map_err(|_| format!("{ctx} is not a valid URL"))?;
    match parsed.scheme() {
        "https" | "http" => {}
        _ => return Err(format!("{ctx} must use http or https")),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{ctx} must not contain embedded credentials"));
    }
    let host = parsed
        .host()
        .ok_or_else(|| format!("{ctx} is missing a host"))?;
    match host {
        Host::Domain(d) => {
            let lower = d.trim_end_matches('.').to_ascii_lowercase();
            if lower == "localhost" || lower.ends_with(".localhost") {
                return Err(format!("{ctx} must not target localhost"));
            }
        }
        Host::Ipv4(v4) => {
            if is_disallowed_remote_ipv4(v4) {
                return Err(format!(
                    "{ctx} must not target loopback, unspecified, or link-local addresses"
                ));
            }
        }
        Host::Ipv6(v6) => {
            if IpAddr::V6(v6).to_canonical().is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
            {
                return Err(format!(
                    "{ctx} must not target loopback, unspecified, or link-local addresses"
                ));
            }
        }
    }
    Ok(())
}

fn is_disallowed_remote_ipv4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast()
}

fn validate_identifier(raw: &str, ctx: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_NAME_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(format!("{ctx} is empty, too long, or contains control chars"));
    }
    Ok(())
}

fn validate_provider_name(name: &str) -> Result<(), String> {
    validate_identifier(name, "rule-provider name")?;
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.contains(':') {
        return Err(format!(
            "rule-provider '{name}' contains disallowed path characters"
        ));
    }
    Ok(())
}

/// Sanitize a runtime error string so logs/IPC responses remain bounded and
/// free of control characters.
pub fn sanitize_error_message(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(512)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "engine error".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_DINGO_YAML: &str = r#"
mode: rule
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 119.29.29.29
    - 223.5.5.5
proxies:
  - name: entry-a
    type: anytls
    server: entry-a.example.com
    port: 443
    password: "super-secret-password"
    sni: entry-a.example.com
    udp: true
  - name: entry-b
    type: hysteria2
    server: entry-b.example.com
    port: 8443
    password: "hy2:secret#1"
    sni: entry-b.example.com
    skip-cert-verify: true
    udp: true
  - name: exit
    type: socks5
    server: exit.example.com
    port: 1080
    username: "s5-user"
    password: "s5-password"
    udp: true
    dialer-proxy: entry
proxy-groups:
  - name: entry
    type: fallback
    proxies:
      - entry-a
      - entry-b
    url: "https://probe.example.com/generate_204"
    interval: 60
    lazy: false
rule-providers:
  ai-services:
    type: inline
    behavior: domain
    payload:
      - "+.example.org"
      - "api.example.net"
  remote-rules:
    type: http
    behavior: domain
    format: mrs
    url: "https://rules.example.com/list.mrs"
    interval: 3600
rules:
  - RULE-SET,ai-services,exit
  - RULE-SET,remote-rules,exit
  - DOMAIN-SUFFIX,example.com,DIRECT
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - MATCH,exit
"#;

    #[test]
    fn accepts_compiled_dingo_yaml_and_strips_unsafe_surface() {
        let cfg = sanitize_dingo_yaml(SAMPLE_DINGO_YAML).expect("valid Dingo YAML");
        assert!(!cfg.ipv6);
        assert_eq!(cfg.fake_ip_range, "28.0.0.0/8".parse::<Ipv4Net>().unwrap());
        assert_eq!(cfg.raw.allow_lan, Some(false));
        assert_eq!(cfg.raw.bind_address.as_deref(), Some("127.0.0.1"));
        assert!(cfg.raw.mixed_port.is_none());
        assert!(cfg.raw.port.is_none());
        assert!(cfg.raw.socks_port.is_none());
        assert!(cfg.raw.external_controller.is_none());
        assert!(cfg.raw.secret.is_none());
        assert!(cfg.raw.tun.is_none());
        assert!(cfg.raw.listeners.is_none());
        assert_eq!(cfg.raw.connection_notes, Some(true));
        assert_eq!(cfg.raw.logbook.as_ref().and_then(|l| l.enable), Some(false));
        assert_eq!(
            cfg.raw.traffic_ledger.as_ref().and_then(|l| l.enable),
            Some(false)
        );
        let dns = cfg.raw.dns.as_ref().expect("dns present");
        assert_eq!(dns.enable, Some(true));
        assert!(dns.listen.is_none());
        assert_eq!(dns.enhanced_mode.as_deref(), Some("fake-ip"));
        assert_eq!(dns.store_fake_ip, Some(false));
    }

    #[test]
    fn overrides_legacy_host_listener_and_tun_keys_safely() {
        let yaml = r#"
mixed-port: 7890
port: 7891
socks-port: 7892
allow-lan: true
bind-address: "0.0.0.0"
external-controller: "0.0.0.0:9090"
secret: "weak"
tun:
  enable: true
  device: "EvilAdapter"
  auto-route: false
  dns-hijack: []
dns:
  enable: false
  listen: "0.0.0.0:53"
  enhanced-mode: redir-host
  store-fake-ip: true
proxies:
  - name: p1
    type: direct
rules:
  - MATCH,p1
"#;
        let cfg = sanitize_dingo_yaml(yaml).expect("legacy keys overridden safely");
        assert!(cfg.raw.mixed_port.is_none());
        assert!(cfg.raw.port.is_none());
        assert!(cfg.raw.socks_port.is_none());
        assert_eq!(cfg.raw.allow_lan, Some(false));
        assert_eq!(cfg.raw.bind_address.as_deref(), Some("127.0.0.1"));
        assert!(cfg.raw.external_controller.is_none());
        assert!(cfg.raw.secret.is_none());
        assert!(cfg.raw.tun.is_none());
        let dns = cfg.raw.dns.as_ref().unwrap();
        assert_eq!(dns.enable, Some(true));
        assert!(dns.listen.is_none());
        assert_eq!(dns.enhanced_mode.as_deref(), Some("fake-ip"));
        assert_eq!(dns.store_fake_ip, Some(false));
    }

    #[test]
    fn rejects_privileged_boundary_hazards() {
        let cases = [
            // External UI / archive download
            ("external-ui: C:\\Windows\nproxies: []\n", "external-ui"),
            ("external-ui-url: https://evil.example/ui.zip\n", "external-ui"),
            // Arbitrary geodata paths / URLs (including ASN overrides)
            ("geodata:\n  mmdb-path: \\\\evil\\share\\a.mmdb\n", "geodata"),
            ("geodata:\n  asn-path: \\\\evil\\share\\ASN.mmdb\n", "geodata"),
            (
                "geodata:\n  url:\n    asn: https://evil.example/GeoLite2-ASN.mmdb\n",
                "geodata",
            ),
            ("geox-url:\n  mmdb: https://evil.example/a.mmdb\n", "geodata"),
            ("geox-url:\n  asn: https://evil.example/ASN.mmdb\n", "geodata"),
            // Custom listeners & tproxy
            ("tproxy-port: 7893\n", "tproxy-port"),
            (
                "listeners:\n  - name: bad\n    type: mixed\n    port: 9999\n",
                "listeners",
            ),
            // Proxy providers & subscriptions
            (
                "proxy-providers:\n  p:\n    type: file\n    path: C:\\secret.yaml\n",
                "proxy-providers",
            ),
            (
                "subscriptions:\n  - name: s\n    url: https://evil.example/sub\n",
                "subscriptions",
            ),
            // File rule-provider & path traversal
            (
                "rule-providers:\n  r:\n    type: file\n    behavior: domain\n    path: C:\\x.yaml\n",
                "path",
            ),
            (
                "rule-providers:\n  r:\n    type: http\n    behavior: domain\n    url: https://example.com/r.yaml\n    path: C:\\evil.yaml\n",
                "path",
            ),
            (
                "rule-providers:\n  r:\n    type: http\n    behavior: domain\n    url: http://127.0.0.1:8080/r.yaml\n",
                "loopback",
            ),
            (
                "rule-providers:\n  r:\n    type: http\n    behavior: domain\n    url: http://169.254.169.254/latest/meta-data/\n",
                "link-local",
            ),
            // Proxy command execution & local file read & interface override
            (
                "proxies:\n  - name: ss1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: p\n    plugin: cmd.exe\n",
                "plugin",
            ),
            (
                "proxies:\n  - name: h1\n    type: hysteria2\n    server: 1.2.3.4\n    port: 443\n    password: p\n    ca: \\\\evil\\share\\ca.pem\n",
                "ca",
            ),
            (
                "proxies:\n  - name: a1\n    type: anytls\n    server: 1.2.3.4\n    port: 443\n    password: p\n    interface-name: Ethernet\n",
                "interface-name",
            ),
            // Loopback / system / TUN DNS nameservers
            (
                "dns:\n  enable: true\n  nameserver:\n    - system\n",
                "system/dhcp",
            ),
            (
                "dns:\n  enable: true\n  nameserver:\n    - 127.0.0.1\n",
                "loopback",
            ),
            (
                "dns:\n  enable: true\n  nameserver:\n    - 198.18.0.2\n",
                "TUN subnet",
            ),
            // Disallowed rules
            ("rules:\n  - PROCESS-NAME,cmd.exe,DIRECT\n", "PROCESS-NAME"),
            ("rules:\n  - GEOSITE,cn,DIRECT\n", "GEOSITE"),
            // NUL byte
            ("mode: rule\0\n", "NUL"),
            // Unknown proxy type
            (
                "proxies:\n  - name: bad\n    type: definitely-not-a-protocol\n    server: 1.2.3.4\n    port: 443\n",
                "unsupported proxy type",
            ),
        ];

        for (yaml, expected_substr) in cases {
            let err = sanitize_dingo_yaml(yaml)
                .expect_err(&format!("expected rejection for case containing {expected_substr}"));
            assert!(
                err.contains(expected_substr),
                "case '{expected_substr}' got unexpected error: {err}"
            );
        }
    }

    #[test]
    fn yaml_parse_error_never_leaks_secret_text() {
        let broken = "proxies:\n  - name: p1\n    password: MY_ULTRA_SECRET_TOKEN_12345\n    bad: [unclosed\n";
        let err = sanitize_dingo_yaml(broken).unwrap_err();
        assert!(!err.contains("MY_ULTRA_SECRET_TOKEN_12345"), "{err}");
    }

    #[test]
    fn rejects_oversized_yaml() {
        let huge = "a".repeat(MAX_YAML_BYTES + 1);
        let err = sanitize_dingo_yaml(&huge).unwrap_err();
        assert!(err.contains("maximum size"), "{err}");
    }

    #[test]
    fn honors_ipv6_flag_and_clamps_intervals() {
        let yaml = r#"
ipv6: true
tcp-idle-timeout: 1
tcp-connect-timeout: 9999
proxies:
  - name: p1
    type: direct
proxy-groups:
  - name: g1
    type: fallback
    proxies: [p1]
    url: https://probe.example.com/204
    interval: 1
rules:
  - MATCH,g1
"#;
        let cfg = sanitize_dingo_yaml(yaml).expect("valid config");
        assert!(cfg.ipv6);
        assert_eq!(cfg.raw.tcp_idle_timeout, Some(MIN_TCP_IDLE_TIMEOUT_SECS));
        assert_eq!(
            cfg.raw.tcp_connect_timeout,
            Some(MAX_TCP_CONNECT_TIMEOUT_SECS)
        );
        assert_eq!(
            cfg.raw.proxy_groups.as_ref().unwrap()[0].interval,
            Some(MIN_GROUP_INTERVAL_SECS)
        );
    }

    #[test]
    fn accepts_ip_asn_inline_classical_and_single_rules_with_no_resolve() {
        let yaml = r#"
mode: rule
proxies:
  - name: exit
    type: direct
rule-providers:
  cf-asn:
    type: inline
    behavior: classical
    payload:
      - "IP-ASN,13335"
      - "IP-ASN,15169,no-resolve"
      - "ip-asn, 16509 , NO-RESOLVE"
rules:
  - RULE-SET,cf-asn,exit
  - RULE-SET,cf-asn,exit,no-resolve
  - IP-ASN,13335,exit
  - IP-ASN,13335,DIRECT,no-resolve
  - ip-asn, 15169 , exit , NO-RESOLVE
  - MATCH,DIRECT
"#;
        let cfg = sanitize_dingo_yaml(yaml).expect("valid IP-ASN config");
        assert!(cfg.raw.geodata.is_none());
        assert!(cfg.raw.geox_url.is_none());

        let providers = cfg.raw.rule_providers.as_ref().expect("providers");
        let payload = providers["cf-asn"].payload.as_ref().expect("payload");
        assert_eq!(
            payload,
            &vec![
                "IP-ASN,13335".to_string(),
                "IP-ASN,15169,no-resolve".to_string(),
                "IP-ASN,16509,no-resolve".to_string(),
            ]
        );

        let rules = cfg.raw.rules.as_ref().expect("rules");
        assert_eq!(
            rules,
            &vec![
                "RULE-SET,cf-asn,exit".to_string(),
                "RULE-SET,cf-asn,exit,no-resolve".to_string(),
                "IP-ASN,13335,exit".to_string(),
                "IP-ASN,13335,DIRECT,no-resolve".to_string(),
                "IP-ASN,15169,exit,no-resolve".to_string(),
                "MATCH,DIRECT".to_string(),
            ]
        );
    }

    #[test]
    fn rejects_src_ip_asn_and_invalid_ip_asn_forms() {
        let cases = [
            // Direct SRC-IP-ASN in rules, classical inline, and compound rules
            ("rules:\n  - SRC-IP-ASN,13335,DIRECT\n", "SRC-IP-ASN"),
            (
                "rule-providers:\n  cf:\n    type: inline\n    behavior: classical\n    payload:\n      - SRC-IP-ASN,13335\nrules:\n  - RULE-SET,cf,DIRECT\n",
                "SRC-IP-ASN",
            ),
            (
                "rules:\n  - AND,((SRC-IP-ASN,13335),(DST-PORT,443)),DIRECT\n",
                "SRC-IP-ASN",
            ),
            // Implicit SRC-IP-ASN via `,src` flag on IP-ASN (top-level, classical, compound)
            ("rules:\n  - IP-ASN,13335,DIRECT,src\n", "SRC-IP-ASN"),
            ("rules:\n  - IP-ASN,13335,DIRECT,no-resolve,src\n", "SRC-IP-ASN"),
            ("rules:\n  - IP-ASN,13335,DIRECT,SRC,no-resolve\n", "SRC-IP-ASN"),
            (
                "rule-providers:\n  cf:\n    type: inline\n    behavior: classical\n    payload:\n      - IP-ASN,13335,src\nrules:\n  - RULE-SET,cf,DIRECT\n",
                "SRC-IP-ASN",
            ),
            (
                "rule-providers:\n  cf:\n    type: inline\n    behavior: classical\n    payload:\n      - IP-ASN,13335,no-resolve,src\nrules:\n  - RULE-SET,cf,DIRECT\n",
                "SRC-IP-ASN",
            ),
            (
                "rules:\n  - AND,((IP-ASN,13335,src),(DST-PORT,443)),DIRECT\n",
                "IP-ASN",
            ),
            (
                "rules:\n  - NOT,((IP-ASN,13335,no-resolve,src)),DIRECT\n",
                "IP-ASN",
            ),
            // Source-axis swap via RULE-SET,...,src
            (
                "rule-providers:\n  cf:\n    type: inline\n    behavior: classical\n    payload:\n      - IP-ASN,13335\nrules:\n  - RULE-SET,cf,DIRECT,src\n",
                "src",
            ),
            (
                "rule-providers:\n  cf:\n    type: inline\n    behavior: classical\n    payload:\n      - IP-ASN,13335\nrules:\n  - RULE-SET,cf,DIRECT,no-resolve,src\n",
                "src",
            ),
            // Invalid ASN payloads and malformed shapes
            ("rules:\n  - IP-ASN,0,DIRECT\n", "greater than 0"),
            ("rules:\n  - IP-ASN,AS13335,DIRECT\n", "positive integer"),
            ("rules:\n  - IP-ASN,-1,DIRECT\n", "positive integer"),
            ("rules:\n  - IP-ASN,4294967296,DIRECT\n", "out of range"),
            ("rules:\n  - IP-ASN,13335\n", "requires format"),
            ("rules:\n  - IP-ASN,13335,DIRECT,unknown-flag\n", "no-resolve"),
            (
                "rule-providers:\n  cf:\n    type: inline\n    behavior: classical\n    payload:\n      - IP-ASN,13335,DIRECT\nrules:\n  - RULE-SET,cf,DIRECT\n",
                "no-resolve",
            ),
            (
                "rule-providers:\n  cf:\n    type: inline\n    behavior: classical\n    payload:\n      - IP-ASN,0\nrules:\n  - RULE-SET,cf,DIRECT\n",
                "greater than 0",
            ),
        ];

        for (yaml, expected_substr) in cases {
            let err = sanitize_dingo_yaml(yaml).expect_err(&format!(
                "expected rejection for IP-ASN case containing '{expected_substr}':\n{yaml}"
            ));
            assert!(
                err.contains(expected_substr),
                "case '{expected_substr}' got unexpected error: {err}"
            );
        }
    }
}
