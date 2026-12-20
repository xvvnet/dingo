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

export const NODE_TYPES: readonly NodeType[] = ["anytls", "hysteria2", "socks5"];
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
  "RULE-SET",
];
export const TABS: readonly Tab[] = ["nodes", "groups", "sets", "rules", "publish"];

/* MRS 是二进制规则集,只有域名 / IP 段两种类型能用 */
export const MRS_BEHAVIORS: ReadonlySet<string> = new Set(["domain", "ipcidr"]);
export const NO_RESOLVE_TYPES: ReadonlySet<string> = new Set(["IP-CIDR", "IP-CIDR6", "GEOIP", "RULE-SET"]);

export const VALUE_PLACEHOLDER: Readonly<Record<string, string>> = {
  DOMAIN: "www.example.com",
  "DOMAIN-SUFFIX": "example.com",
  "DOMAIN-KEYWORD": "example",
  "IP-CIDR": "10.0.0.0/8",
  "IP-CIDR6": "fd00::/8",
  GEOIP: "CN",
};

export const isTlsType = (type: string): boolean => type === "anytls" || type === "hysteria2";
