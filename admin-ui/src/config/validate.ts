import { ASN_MAX, CLASSICAL_NO_RESOLVE, CLASSICAL_TYPES, LIMITS, MRS_BEHAVIORS, RESERVED, SS_CIPHERS, SS_KEY_BYTES, SS_MULTI_KEY, hasDialer, hasUsername, isHttpProxy, isTlsType } from "./constants";
import { arr, str, toInt, trim } from "./model";
import type { EditConfig, Issue, IssueTab, Validation } from "./types";
import { ROOT_ID } from "./types";
import type { Translate } from "./i18n";

/* 规则与服务端 config_compiler.rs 对齐:界面里提示的问题,就是保存/发布时服务端会拒绝的问题。 */

const utf8 = new TextEncoder();
export const byteLength = (s: string): number => utf8.encode(s).length;

/* ───────────── 语法判断 ───────────── */

const OCTET = /^(0|[1-9]\d{0,2})$/;

export function isIPv4(s: string): boolean {
  const p = s.split(".");
  return p.length === 4 && p.every((x) => OCTET.test(x) && Number(x) <= 255);
}

export function isIPv6(s: string): boolean {
  if (!/^[0-9A-Fa-f:.]+$/.test(s) || !s.includes(":")) return false;
  const dbl = s.split("::");
  if (dbl.length > 2) return false;
  const head = dbl[0] ? dbl[0].split(":") : [];
  const tail = dbl.length === 2 && dbl[1] ? dbl[1].split(":") : [];
  const parts = head.concat(tail);
  let count = 0;
  for (let i = 0; i < parts.length; i += 1) {
    const p = parts[i] ?? "";
    if (p.includes(".")) {
      const last = i === parts.length - 1 && (dbl.length === 1 || tail.length > 0);
      if (!last || !isIPv4(p)) return false;
      count += 2;
    } else {
      if (!/^[0-9A-Fa-f]{1,4}$/.test(p)) return false;
      count += 1;
    }
  }
  return dbl.length === 2 ? count <= 7 : count === 8;
}

const LABEL_RE = /^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$/;
/* 服务端只接受 ASCII 主机名(国际化域名需要写成 punycode) */
export function isHostname(s: string): boolean {
  if (!s || s.length > 253) return false;
  return s.split(".").every((l) => l.length > 0 && l.length <= 63 && LABEL_RE.test(l));
}

export const isHost = (s: string): boolean => isIPv4(s) || isIPv6(s) || isHostname(s);

export function isCidr4(s: string): boolean {
  const i = s.indexOf("/");
  if (i < 0) return false;
  const m = s.slice(i + 1);
  return isIPv4(s.slice(0, i)) && /^\d{1,2}$/.test(m) && Number(m) <= 32;
}

export function isCidr6(s: string): boolean {
  const i = s.indexOf("/");
  if (i < 0) return false;
  const m = s.slice(i + 1);
  return isIPv6(s.slice(0, i)) && /^\d{1,3}$/.test(m) && Number(m) <= 128;
}

function validPort(text: string): boolean {
  if (!/^\d{1,5}$/.test(text)) return false;
  const n = Number(text);
  return n >= 1 && n <= 65_535;
}

export function isHttpUrl(raw: string): boolean {
  const s = raw.trim();
  if (!s || byteLength(s) > LIMITS.urlBytes || /\s/.test(s)) return false;
  const rest = s.startsWith("https://") ? s.slice(8) : s.startsWith("http://") ? s.slice(7) : null;
  if (rest === null) return false;
  const authority = rest.split(/[/?#]/)[0] ?? "";
  if (!authority || authority.includes("@")) return false;
  let host: string;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close < 0) return false;
    const v6 = authority.slice(1, close);
    const after = authority.slice(close + 1);
    if (!isIPv6(v6)) return false;
    if (after.startsWith(":")) {
      if (!validPort(after.slice(1))) return false;
    } else if (after) {
      return false;
    }
    host = v6;
  } else {
    const colon = authority.lastIndexOf(":");
    if (colon >= 0) {
      if (!validPort(authority.slice(colon + 1))) return false;
      host = authority.slice(0, colon);
    } else {
      host = authority;
    }
  }
  if (!host) return false;
  return isIPv4(host) || isIPv6(host) || isHostname(host);
}

/* 规则组 domain 行:允许 +. / *. / . 前缀与 * 通配标签 */
export function isDomainPattern(raw: string): boolean {
  const s = raw.trim();
  // eslint-disable-next-line no-control-regex
  if (!s || s.length > 255 || /[^\u0000-\u007f]/.test(s) || /\s/.test(s)) return false;
  if (/[,/:]/.test(s)) return false;
  const body = s.startsWith("+.") || s.startsWith("*.") ? s.slice(2) : s.startsWith(".") ? s.slice(1) : s;
  if (!body || body.startsWith(".") || body.endsWith(".") || body.includes("..")) return false;
  return body.split(".").every((label) => {
    if (!label || label.length > 63) return false;
    if (label === "*") return true;
    if (label.startsWith("-") || label.endsWith("-")) return false;
    return /^[A-Za-z0-9_*-]+$/.test(label);
  });
}

const GEOIP_RE = /^([A-Za-z]{2}|lan|private)$/i;
/* eslint-disable-next-line no-control-regex */
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

/* AS 号:纯十进制数字(不带 AS 前缀、符号),1..4294967295 */
export function isAsn(s: string): boolean {
  const value = Number(s);
  return /^[0-9]+$/.test(s) && value >= 1 && value <= ASN_MAX;
}

/* 返回错误文案(按 t 的语言),合法则返回 "" */
export function ruleValueError(type: string, v: string, t: Translate): string {
  if (!v) return t("v.rule.required");
  if (/[,\s]/.test(v) && type !== "DOMAIN-KEYWORD") return t("v.noCommaSpace");
  if (/[,\n\r]/.test(v)) return t("v.noCommaNl");
  if (CONTROL_RE.test(v)) return t("v.invisible");
  switch (type) {
    case "DOMAIN":
      return isHostname(v) ? "" : t("v.domain");
    case "DOMAIN-SUFFIX":
      return isHostname(v) ? "" : t("v.suffix");
    case "DOMAIN-KEYWORD":
      return /\s/.test(v) || v.includes("..") ? t("v.keywordWs") : "";
    case "IP-CIDR":
      return isCidr4(v) ? "" : t("v.cidr4");
    case "IP-CIDR6":
      return isCidr6(v) ? "" : t("v.cidr6");
    case "GEOIP":
      return GEOIP_RE.test(v) ? "" : t("v.geoip");
    case "IP-ASN":
      return isAsn(v) ? "" : t("v.asn");
    default:
      return "";
  }
}

const PORT_SPEC = (val: string): boolean =>
  val.split("/").every((part) => {
    const p = part.trim();
    const dash = p.indexOf("-");
    if (dash >= 0) {
      const a = p.slice(0, dash);
      const b = p.slice(dash + 1);
      return validPort(a) && validPort(b) && Number(a) <= Number(b);
    }
    return validPort(p);
  });

export function payloadLineError(behavior: string, line: string, t: Translate): string {
  if (byteLength(line) > LIMITS.fieldBytes) return t("v.tooLong", { n: LIMITS.fieldBytes });
  if (behavior === "domain") return isDomainPattern(line) ? "" : t("v.domain");
  if (behavior === "ipcidr") return isCidr4(line) || isCidr6(line) ? "" : t("v.payload.cidr");
  const p = line.split(",").map((x) => x.trim());
  const ty = (p[0] ?? "").toUpperCase();
  const val = p[1] ?? "";
  const flag = p[2];
  if (!CLASSICAL_TYPES.includes(ty)) {
    return t("v.payload.type");
  }
  if (p.length < 2 || p.length > 3 || !p[0] || !val || (flag !== undefined && flag.toLowerCase() !== "no-resolve")) {
    return t("v.payload.format");
  }
  if (flag !== undefined && !CLASSICAL_NO_RESOLVE.includes(ty)) return t("v.payload.noResolve");
  switch (ty) {
    case "DST-PORT":
    case "SRC-PORT":
      return PORT_SPEC(val) ? "" : t("v.payload.format");
    case "NETWORK":
      return ["tcp", "udp"].includes(val.toLowerCase()) ? "" : t("v.payload.format");
    case "DOMAIN-KEYWORD":
      return /\s/.test(val) || val.includes("..") ? t("v.keywordWs") : "";
    default:
      return ruleValueError(ty, val, t);
  }
}

const B64_STD = /^[A-Za-z0-9+/]+={0,2}$/;
const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* 标准 Base64(带 = 补位、末尾无多余比特)解码后的字节数;不合法返回 -1。不接受 URL 安全字母表与空白。 */
export function base64Bytes(s: string): number {
  if (!s || s.length % 4 !== 0 || !B64_STD.test(s)) return -1;
  const pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
  if (pad) {
    const last = B64_ALPHABET.indexOf(s.charAt(s.length - pad - 1));
    if (last & (pad === 2 ? 0x0f : 0x03)) return -1;
  }
  return (s.length / 4) * 3 - pad;
}

/* Shadowsocks 密钥:SS2022 须是标准 Base64 且解码后长度固定(AES 允许冒号分隔的多段同长度密钥);旧加密方式不限格式 */
export function ssKeyError(cipher: string, password: string, t: Translate): string {
  const want = SS_KEY_BYTES[cipher];
  if (want === undefined) return "";
  const parts = SS_MULTI_KEY.has(cipher) ? password.split(":") : [password];
  if (!SS_MULTI_KEY.has(cipher) && password.includes(":")) return t("v.ss.keySingle");
  const bad = parts.findIndex((p) => base64Bytes(p) !== want);
  if (bad < 0) return "";
  return parts.length > 1 ? t("v.ss.keyPart", { i: bad + 1, n: want }) : t("v.ss.key", { n: want });
}

export function nameError(name: string, t: Translate): string {
  if (!name) return t("v.name.required");
  if ([...name].length > LIMITS.nameChars) return t("v.name.long", { n: LIMITS.nameChars });
  if (byteLength(name) > LIMITS.fieldBytes) return t("v.tooLong", { n: LIMITS.fieldBytes });
  if (CONTROL_RE.test(name) || /\u0085/.test(name)) return t("v.name.invisible");
  if (name.includes(",")) return t("v.name.comma");
  const upper = name.toUpperCase();
  if ((RESERVED as readonly string[]).includes(upper)) return t("v.name.reserved", { n: name });
  return "";
}

/* ───────────── 整体校验 ───────────── */

const counter = (): Map<string, number> => new Map();
const bump = (m: Map<string, number>, k: string): void => void m.set(k, (m.get(k) ?? 0) + 1);

export function validate(cfg: EditConfig, t: Translate): Validation {
  const res: Validation = { list: [], by: new Map(), tabs: { nodes: 0, groups: 0, sets: 0, rules: 0 } };
  const bad = (tab: IssueTab, id: string, field: string, msg: string): void => {
    const it: Issue = { tab, id, field, msg };
    res.list.push(it);
    res.tabs[tab] += 1;
    const a = res.by.get(id);
    if (a) a.push(it);
    else res.by.set(id, [it]);
  };

  const proxyCount = counter();
  const setCount = counter();
  cfg.nodes.forEach((n) => bump(proxyCount, trim(n.name)));
  cfg.groups.forEach((g) => bump(proxyCount, trim(g.name)));
  cfg.ruleSets.forEach((s) => bump(setCount, trim(s.name)));
  const hasProxy = (n: string): boolean => (proxyCount.get(n) ?? 0) > 0;
  const checkName = (tab: IssueTab, id: string, name: string, counts: Map<string, number>): void => {
    let e = nameError(name, t);
    if (!e && (counts.get(name) ?? 0) > 1) e = t("v.name.dup");
    if (e) bad(tab, id, "name", e);
  };
  const tooLong = (tab: IssueTab, id: string, field: string, value: string, max: number = LIMITS.fieldBytes): boolean => {
    if (byteLength(value) <= max) return false;
    bad(tab, id, field, t("v.tooLong", { n: max }));
    return true;
  };

  cfg.nodes.forEach((n) => {
    const name = trim(n.name);
    checkName("nodes", n.id, name, proxyCount);
    const server = trim(n.server);
    if (!server) bad("nodes", n.id, "server", t("v.server.required"));
    else if (!isHost(server)) bad("nodes", n.id, "server", t("v.server.bad"));
    const port = toInt(n.port);
    if (!(port >= 1 && port <= 65_535 && Math.floor(port) === port)) bad("nodes", n.id, "port", t("v.port"));
    if (n.type === "ss") {
      const cipher = trim(n.cipher);
      const pw = str(n.password);
      if (!cipher) bad("nodes", n.id, "cipher", t("v.cipher.required"));
      else if (!(SS_CIPHERS as readonly string[]).includes(cipher)) bad("nodes", n.id, "cipher", t("v.cipher.bad", { n: cipher }));
      if (!pw) bad("nodes", n.id, "password", t("v.password.required"));
      else {
        const e = ssKeyError(cipher, pw, t);
        if (e) bad("nodes", n.id, "password", e);
      }
    } else if (hasUsername(n.type)) {
      const u = trim(n.username);
      const p = str(n.password);
      if (!!u !== !!p) bad("nodes", n.id, u ? "password" : "username", t("v.socksAuth"));
      if (isHttpProxy(n.type) && u.includes(":")) bad("nodes", n.id, "username", t("v.httpUserColon"));
      tooLong("nodes", n.id, "username", u);
    } else if (!str(n.password)) {
      bad("nodes", n.id, "password", t("v.password.required"));
    }
    tooLong("nodes", n.id, "password", str(n.password));
    if (isTlsType(n.type) && trim(n.sni) && !isHostname(trim(n.sni))) bad("nodes", n.id, "sni", t("v.sni"));
    const d = hasDialer(n.type) ? trim(n.dialerProxy) : "";
    if (d) {
      if (d === name) bad("nodes", n.id, "dialerProxy", t("v.dialer.self"));
      else if (!hasProxy(d)) bad("nodes", n.id, "dialerProxy", t("v.dialer.missing", { n: d }));
    }
  });

  cfg.groups.forEach((g) => {
    const name = trim(g.name);
    checkName("groups", g.id, name, proxyCount);
    if (!g.proxies.length) bad("groups", g.id, "proxies", t("v.members.empty"));
    else if (g.proxies.length > LIMITS.groupProxies) bad("groups", g.id, "proxies", t("v.members.many", { n: LIMITS.groupProxies }));
    const seen = new Set<string>();
    g.proxies.forEach((raw) => {
      const m = trim(raw);
      if (m === name && name) bad("groups", g.id, "proxies", t("v.members.self"));
      else if (!hasProxy(m)) bad("groups", g.id, "proxies", t("v.members.missing", { n: m }));
      else if (seen.has(m)) bad("groups", g.id, "proxies", t("v.members.dup", { n: m }));
      seen.add(m);
    });
    const url = trim(g.url);
    if (!url) bad("groups", g.id, "url", t("v.probe.required"));
    else if (!isHttpUrl(url)) bad("groups", g.id, "url", t("v.probe.bad"));
    const iv = toInt(g.interval);
    if (!(iv >= 1 && iv <= LIMITS.groupInterval && Math.floor(iv) === iv)) bad("groups", g.id, "interval", t("v.probe.interval"));
  });

  /* 循环引用:节点前置代理 / 组成员构成的有向图 */
  const adj = new Map<string, string[]>();
  cfg.nodes.forEach((n) => {
    const d = hasDialer(n.type) ? trim(n.dialerProxy) : "";
    if (d && hasProxy(d)) adj.set(trim(n.name), [d]);
  });
  cfg.groups.forEach((g) => {
    const key = trim(g.name);
    adj.set(key, (adj.get(key) ?? []).concat(g.proxies.map(trim).filter(hasProxy)));
  });
  const state = new Map<string, 1 | 2>();
  const cyc = new Set<string>();
  const dfs = (u: string, stack: string[]): void => {
    state.set(u, 1);
    stack.push(u);
    for (const v of adj.get(u) ?? []) {
      const sv = state.get(v);
      if (sv === 1) {
        for (let j = stack.indexOf(v); j < stack.length; j += 1) cyc.add(stack[j] ?? "");
      } else if (!sv) {
        dfs(v, stack);
      }
    }
    stack.pop();
    state.set(u, 2);
  };
  for (const k of adj.keys()) if (!state.has(k)) dfs(k, []);
  cfg.nodes.forEach((n) => {
    const name = trim(n.name);
    if (cyc.has(name) && hasDialer(n.type) && trim(n.dialerProxy) !== name) bad("nodes", n.id, "dialerProxy", t("v.dialer.cycle"));
  });
  cfg.groups.forEach((g) => {
    const name = trim(g.name);
    if (cyc.has(name) && !g.proxies.map(trim).includes(name)) bad("groups", g.id, "proxies", t("v.members.cycle"));
  });

  let totalPayload = 0;
  cfg.ruleSets.forEach((s) => {
    const name = trim(s.name);
    checkName("sets", s.id, name, setCount);
    if (s.type === "http") {
      const url = trim(s.url);
      if (!url) bad("sets", s.id, "url", t("v.setUrl.required"));
      else if (!isHttpUrl(url)) bad("sets", s.id, "url", t("v.setUrl.bad"));
      const iv = toInt(s.interval);
      if (!(iv >= 1 && iv <= LIMITS.setInterval && Math.floor(iv) === iv)) bad("sets", s.id, "interval", t("v.setInterval"));
      if (s.format === "mrs" && !MRS_BEHAVIORS.has(s.behavior)) bad("sets", s.id, "format", t("v.format.mrs"));
    } else {
      const lines = arr(s.payload).map(trim).filter(Boolean);
      totalPayload += lines.length;
      if (!lines.length) bad("sets", s.id, "payload", t("v.payload.empty"));
      else if (lines.length > LIMITS.setPayload) bad("sets", s.id, "payload", t("v.payload.many", { n: LIMITS.setPayload }));
      let n = 0;
      let first = "";
      lines.forEach((ln, i) => {
        const e = payloadLineError(s.behavior, ln, t);
        if (!e) return;
        n += 1;
        if (!first) first = t("v.payload.line", { i: i + 1, ln: ln.length > 36 ? `${ln.slice(0, 36)}…` : ln, e });
      });
      if (n) bad("sets", s.id, "payload", first + (n > 1 ? t("v.payload.more", { n: n - 1 }) : ""));
    }
  });
  if (totalPayload > LIMITS.totalPayload) {
    const last = [...cfg.ruleSets].reverse().find((s) => s.type !== "http");
    if (last) bad("sets", last.id, "payload", t("v.payload.manyTotal", { n: LIMITS.totalPayload }));
  }

  const targets = new Set<string>(["DIRECT", "REJECT"]);
  cfg.nodes.forEach((x) => targets.add(trim(x.name)));
  cfg.groups.forEach((x) => targets.add(trim(x.name)));
  cfg.rules.forEach((r) => {
    const v = trim(r.value);
    if (r.type === "RULE-SET") {
      if (!v) bad("rules", r.id, "value", t("v.ruleSet.select"));
      else if (!setCount.get(v)) bad("rules", r.id, "value", t("v.ruleSet.missing", { n: v }));
    } else {
      const e = ruleValueError(r.type, v, t);
      if (e) bad("rules", r.id, "value", e);
      else tooLong("rules", r.id, "value", v);
    }
    const tg = trim(r.target);
    if (!tg) bad("rules", r.id, "target", t("v.target.select"));
    else if (!targets.has(tg)) bad("rules", r.id, "target", t("v.target.missing", { n: tg }));
  });
  if (!targets.has(trim(cfg.fallback))) bad("rules", ROOT_ID, "fallback", t("v.fallback.missing", { n: trim(cfg.fallback) }));
  return res;
}
