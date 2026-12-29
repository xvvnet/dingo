/* config.failed 的脱敏诊断:只认固定取值,按固定表显示,从不展示服务器给的原文。 */
import type { Language } from "./shared";

type Labels = Readonly<Record<string, readonly [zh: string, en: string]>>;

const RESOURCE: Labels = {
  config: ["配置", "Config"],
  ruleProvider: ["规则集", "Rule provider"],
  proxyProvider: ["代理集", "Proxy provider"],
  geoData: ["地理数据", "Geo data"],
};
const STAGE: Labels = {
  fetch: ["获取", "Fetch"],
  verify: ["校验", "Verify"],
  apply: ["应用", "Apply"],
  store: ["保存", "Save"],
};
/* "unknown" 不在表内:没有可说的原因就不显示。 */
export const REASON: Labels = {
  network: ["网络错误", "Network error"],
  timeout: ["超时", "Timed out"],
  tls: ["TLS 错误", "TLS error"],
  server: ["服务器错误", "Server error"],
  invalid: ["格式无效", "Invalid data"],
  signature: ["签名无效", "Bad signature"],
  expired: ["已过期", "Expired"],
  outdated: ["版本过旧", "Outdated"],
  device: ["设备不符", "Wrong device"],
  tooLarge: ["超出大小", "Too large"],
  permission: ["权限不足", "Permission denied"],
  unsupported: ["不支持", "Unsupported"],
  fileMissing: ["文件缺失", "File missing"],
};

export interface ConfigFailure {
  resource: string;
  stage: string;
  reason: string;
}

const known = (table: Labels, v: unknown): string =>
  typeof v === "string" && Object.prototype.hasOwnProperty.call(table, v) ? v : "";

export function readFailure(raw: unknown): ConfigFailure | undefined {
  if (raw === null || typeof raw !== "object") return undefined;
  const o = raw as Record<string, unknown>;
  const f = { resource: known(RESOURCE, o.resource), stage: known(STAGE, o.stage), reason: known(REASON, o.reason) };
  return f.resource || f.stage || f.reason ? f : undefined;
}

export function failureText(f: ConfigFailure | undefined, lang: Language): string {
  if (!f) return "";
  const i = lang === "zh" ? 0 : 1;
  return [RESOURCE[f.resource], STAGE[f.stage], REASON[f.reason]].flatMap((label) => (label ? [label[i]] : [])).join(" · ");
}
