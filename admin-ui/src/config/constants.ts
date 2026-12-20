import type { Behavior, GroupType, NodeType, RuleType, SetFormat, SetType, Tab } from "./types";

export { DRAFT_KEY } from "../shell/storage";
export const DEFAULT_PROBE = "https://www.gstatic.com/generate_204";
export const MASK_PASSWORD = "********";

/* 与服务端 config_compiler.rs 保持一致(保留字按大小写不敏感比较)。 */
export const RESERVED = ["DIRECT", "REJECT", "REJECT-DROP", "GLOBAL", "MATCH", "PASS", "PASS-RULE", "COMPATIBLE"] as const;

export const LIMITS = {
  nodes: 512,
  groups: 128,
  ruleSets: 128,
  rules: 4096,
  groupProxies: 512,
  setPayload: 16_384,
  totalPayload: 65_536,
  nameChars: 128,
  fieldBytes: 512,
  urlBytes: 2048,
  groupInterval: 86_400,
  setInterval: 2_592_000,
} as const;

export const NODE_TYPES: readonly NodeType[] = ["anytls", "hysteria2", "socks5", "ss", "http", "https"];
export const GROUP_TYPES: readonly GroupType[] = ["fallback", "url-test", "load-balance"];
export const BEHAVIORS: readonly Behavior[] = ["domain", "ipcidr", "classical"];
export const SET_TYPES: readonly SetType[] = ["inline", "http"];
export const FORMATS: readonly SetFormat[] = ["yaml", "text", "mrs"];
export const RULE_TYPES: readonly RuleType[] = [
  "DOMAIN",
  "DOMAIN-SUFFIX",
  "DOMAIN-KEYWORD",
  "IP-CIDR",
  "IP-CIDR6",
  "GEOIP",
  "IP-ASN",
  "RULE-SET",
];
export const TABS: readonly Tab[] = ["nodes", "groups", "sets", "rules", "publish"];

export const ASN_MAX = 4_294_967_295;
/* 经典规则组每行允许的类型,以及其中支持 no-resolve 的类型 */
export const CLASSICAL_TYPES: readonly string[] = ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN", "DST-PORT", "SRC-PORT", "NETWORK"];
export const CLASSICAL_NO_RESOLVE: readonly string[] = ["IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"];

export const MRS_BEHAVIORS: ReadonlySet<string> = new Set(["domain", "ipcidr"]);
export const NO_RESOLVE_TYPES: ReadonlySet<string> = new Set([...CLASSICAL_NO_RESOLVE, "RULE-SET"]);

export const VALUE_PLACEHOLDER: Readonly<Record<string, string>> = {
  DOMAIN: "www.example.com",
  "DOMAIN-SUFFIX": "example.com",
  "DOMAIN-KEYWORD": "example",
  "IP-CIDR": "10.0.0.0/8",
  "IP-CIDR6": "fd00::/8",
  GEOIP: "CN",
  "IP-ASN": "13335",
};

/* ───────────── 节点协议能力:各字段只对支持它的协议出现,切换协议时据此清理残留 ───────────── */

/* anytls / hysteria2:自带 TLS,可配 SNI */
export const isTlsType = (type: string): boolean => type === "anytls" || type === "hysteria2";
export const isHttpProxy = (type: string): boolean => type === "http" || type === "https";
/* 可选的用户名 + 密码(同填或同空) */
export const hasUsername = (type: string): boolean => type === "socks5" || isHttpProxy(type);
export const hasDialer = (type: string): boolean => type === "socks5" || type === "ss" || isHttpProxy(type);
export const hasUdp = (type: string): boolean => isTlsType(type) || type === "socks5" || type === "ss";
export const hasSkipCert = (type: string): boolean => isTlsType(type) || type === "https";

/* 密码字段的语义族:跨族切换协议时清掉旧密码(AnyTLS 密码、SS 密钥、代理认证密码互不通用) */
export const secretFamily = (type: string): string => (isTlsType(type) ? "tls" : type === "ss" ? "ss" : hasUsername(type) ? "auth" : type);

export const DEFAULT_PORT: Readonly<Record<string, number>> = {
  anytls: 443,
  hysteria2: 443,
  socks5: 1080,
  ss: 8388,
  http: 8080,
  https: 443,
};

export const SS_CIPHERS = [
  "aes-128-gcm",
  "aes-256-gcm",
  "chacha20-ietf-poly1305",
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
] as const;
export const SS_DEFAULT_CIPHER = "aes-256-gcm";
/* SS2022:密钥是标准 Base64,解码后须为固定字节数 */
export const SS_KEY_BYTES: Readonly<Record<string, number>> = {
  "2022-blake3-aes-128-gcm": 16,
  "2022-blake3-aes-256-gcm": 32,
  "2022-blake3-chacha20-poly1305": 32,
};
/* 仅 AES 的 SS2022 支持「服务端密钥:用户密钥」冒号分隔的多段密钥 */
export const SS_MULTI_KEY: ReadonlySet<string> = new Set(["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"]);
