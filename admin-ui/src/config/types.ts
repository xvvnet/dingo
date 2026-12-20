/* 配置编辑器的类型。线上(wire)形状与服务端 ManagedConfig 一一对应;
 * 编辑形状在其上多一个仅存在于浏览器内的稳定 id,用来定位校验问题、保持展开/焦点状态。 */

export type Lang = "zh" | "en";

export type NodeType = "anytls" | "hysteria2" | "socks5" | "ss" | "http" | "https";
export type GroupType = "fallback" | "url-test" | "load-balance";
export type Behavior = "domain" | "ipcidr" | "classical";
export type SetType = "inline" | "http";
export type SetFormat = "yaml" | "text" | "mrs";
export type RuleType =
  | "DOMAIN"
  | "DOMAIN-SUFFIX"
  | "DOMAIN-KEYWORD"
  | "IP-CIDR"
  | "IP-CIDR6"
  | "GEOIP"
  | "IP-ASN"
  | "RULE-SET";

export type IssueTab = "nodes" | "groups" | "sets" | "rules";
export type Tab = IssueTab | "publish";

/* 取值字段用 string:服务端旧数据里可能存在未知取值,界面按「(不存在)」展示而不是悄悄改写。 */
export interface WireNode {
  name: string;
  type: string;
  server: string;
  port: number;
  cipher?: string;
  username?: string;
  password?: string;
  sni?: string;
  udp?: boolean;
  dialerProxy?: string;
  skipCertVerify?: boolean;
}

export interface WireGroup {
  name: string;
  type: string;
  proxies: string[];
  url: string;
  interval: number;
}

export interface WireRuleSet {
  name: string;
  behavior: string;
  type: string;
  payload?: string[];
  url?: string;
  interval?: number;
  format?: string;
}

export interface WireRule {
  type: string;
  value: string;
  target: string;
  noResolve?: boolean;
}

export interface WireConfig {
  nodes: WireNode[];
  groups: WireGroup[];
  ruleSets: WireRuleSet[];
  rules: WireRule[];
  fallback: string;
  ipv6: boolean;
}

export type EditNode = WireNode & { id: string };
export type EditGroup = WireGroup & { id: string };
export type EditRuleSet = WireRuleSet & { id: string };
export type EditRule = WireRule & { id: string };

export interface EditConfig {
  nodes: EditNode[];
  groups: EditGroup[];
  ruleSets: EditRuleSet[];
  rules: EditRule[];
  fallback: string;
  ipv6: boolean;
}

export type ListKey = "nodes" | "groups" | "ruleSets" | "rules";

/* 校验问题:id 是对象 id(兜底/IPv6 属于根,id 为 ROOT_ID)。 */
export const ROOT_ID = "root";

export interface Issue {
  tab: IssueTab;
  id: string;
  field: string;
  msg: string;
}

export interface Validation {
  list: Issue[];
  by: Map<string, Issue[]>;
  tabs: Record<IssueTab, number>;
}

export interface ConfigResponse {
  version: number;
  config: unknown;
}

export interface PublishResponse {
  published?: number;
  targets?: unknown;
}

export interface PreviewResponse {
  yaml?: string;
}
