import { hasDialer } from "./constants";
import { trim } from "./model";
import type { EditConfig } from "./types";

/* 节点 / 代理组 / 规则组的引用关系:统计、级联改名、删除时清理。
 * 函数直接修改传入的对象,所以既能用于普通对象(测试),也能用于 store 的 produce 草稿。 */

export interface ProxyRefs {
  groups: number;
  nodes: number;
  rules: number;
  fallback: number;
}

export function proxyRefs(d: EditConfig, name: string): ProxyRefs {
  const out: ProxyRefs = { groups: 0, nodes: 0, rules: 0, fallback: 0 };
  d.groups.forEach((g) => {
    if (g.proxies.some((p) => trim(p) === name)) out.groups += 1;
  });
  d.nodes.forEach((n) => {
    if (hasDialer(n.type) && trim(n.dialerProxy) === name) out.nodes += 1;
  });
  d.rules.forEach((r) => {
    if (trim(r.target) === name) out.rules += 1;
  });
  if (trim(d.fallback) === name) out.fallback = 1;
  return out;
}

export function setRefs(d: EditConfig, name: string): { rules: number } {
  let n = 0;
  d.rules.forEach((r) => {
    if (r.type === "RULE-SET" && trim(r.value) === name) n += 1;
  });
  return { rules: n };
}

export const refTotal = (o: ProxyRefs): number => o.groups + o.nodes + o.rules + o.fallback;

export function renameProxy(d: EditConfig, oldName: string, newName: string): number {
  let n = 0;
  d.groups.forEach((g) => {
    g.proxies = g.proxies.map((p) => {
      if (trim(p) === oldName) {
        n += 1;
        return newName;
      }
      return p;
    });
  });
  d.nodes.forEach((x) => {
    if (trim(x.dialerProxy) === oldName) {
      x.dialerProxy = newName;
      n += 1;
    }
  });
  d.rules.forEach((r) => {
    if (trim(r.target) === oldName) {
      r.target = newName;
      n += 1;
    }
  });
  if (trim(d.fallback) === oldName) {
    d.fallback = newName;
    n += 1;
  }
  return n;
}

export function renameSet(d: EditConfig, oldName: string, newName: string): number {
  let n = 0;
  d.rules.forEach((r) => {
    if (r.type === "RULE-SET" && trim(r.value) === oldName) {
      r.value = newName;
      n += 1;
    }
  });
  return n;
}

export function clearProxyRefs(d: EditConfig, name: string): void {
  d.groups.forEach((g) => {
    g.proxies = g.proxies.filter((p) => trim(p) !== name);
  });
  d.nodes.forEach((x) => {
    if (trim(x.dialerProxy) === name) x.dialerProxy = "";
  });
  d.rules.forEach((r) => {
    if (trim(r.target) === name) r.target = "";
  });
  if (trim(d.fallback) === name) d.fallback = "DIRECT";
}

export function clearSetRefs(d: EditConfig, name: string): void {
  d.rules.forEach((r) => {
    if (r.type === "RULE-SET" && trim(r.value) === name) r.value = "";
  });
}
