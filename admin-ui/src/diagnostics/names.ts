/** Readable names for the server's log allowlist. Unlisted values are shown as they arrived. */
import { REASON } from "../failure";
import type { Language } from "../shared";
import { t as trafficText, type MsgKey } from "../traffic/i18n";

type Labels = Readonly<Record<string, readonly [zh: string, en: string]>>;

export const MODULES = ["connection", "config", "network", "tunnel"] as const;

const MODULE: Labels = {
  connection: ["连接", "Connection"],
  config: ["配置", "Config"],
  network: ["网络", "Network"],
  tunnel: ["隧道", "Tunnel"],
};

/** Keyed by `module.code`. */
const CODE: Labels = {
  "connection.control_connected": ["控制通道已连接", "Control channel connected"],
  "connection.control_connect_failed": ["控制通道连接失败", "Control channel connect failed"],
  "connection.control_connection_lost": ["控制连接断开", "Control connection lost"],
  "connection.control_heartbeat_timeout": ["心跳超时", "Heartbeat timed out"],
  // Derived by the server from failed or timed-out connection samples.
  "connection.flow_failed": ["连接失败", "Connection failed"],
  "connection.flow_timeout": ["连接超时", "Connection timed out"],
  "config.applied": ["配置已应用", "Config applied"],
  "config.fetch_failed": ["配置获取失败", "Config fetch failed"],
  "config.verify_failed": ["配置校验失败", "Config verification failed"],
  "config.apply_failed": ["配置应用失败", "Config apply failed"],
  "config.store_failed": ["配置保存失败", "Config save failed"],
  "network.request_failed": ["网络请求失败", "Network request failed"],
  "tunnel.runtime_error": ["隧道运行错误", "Tunnel runtime error"],
  "tunnel.start_failed": ["隧道启动失败", "Tunnel start failed"],
  "tunnel.config_expired": ["配置已过期", "Config expired"],
  "tunnel.state_connecting": ["隧道连接中", "Tunnel connecting"],
  "tunnel.state_connected": ["隧道已连接", "Tunnel connected"],
  "tunnel.state_disconnecting": ["隧道断开中", "Tunnel disconnecting"],
  "tunnel.state_disconnected": ["隧道已断开", "Tunnel disconnected"],
};

const pick = (table: Labels, key: string, lang: Language, fallback: string): string =>
  Object.prototype.hasOwnProperty.call(table, key) ? table[key]![lang === "en" ? 1 : 0] : fallback;

export const moduleLabel = (module: string, lang: Language) => pick(MODULE, module, lang, module);
export const codeLabel = (module: string, code: string, lang: Language) => pick(CODE, `${module}.${code}`, lang, code);
/* Connection faults use the same stage and reason values as the Connections page. */
const STAGES = ["dns", "routing", "dial", "handshake", "relay"];
const FLOW_REASONS = [
  "noAvailableNodes",
  "dnsFailed",
  "connectionRefused",
  "connectionReset",
  "networkUnreachable",
  "tlsFailed",
  "authFailed",
  "timeout",
  "udpUnsupported",
  "writeFailed",
  "noResponse",
  "unknown",
];

export const stageLabel = (stage: string, lang: Language) =>
  STAGES.includes(stage) ? trafficText(lang, `st.${stage}` as MsgKey) : stage;
export const reasonLabel = (reason: string, lang: Language) =>
  FLOW_REASONS.includes(reason) ? trafficText(lang, `re.${reason}` as MsgKey) : pick(REASON, reason, lang, reason);
