/* 部署进度:只记录「本次发布」的目标用户(及服务器返回的目标修订),
 * 状态完全来自 GET /live?watch=0;没有的数据就显示为未知,不推断。 */

import { readFailure, type ConfigFailure } from "../failure";

export const POLL_MS = 3000;
export const POLL_MAX_MS = 15_000;
export const MAX_ROWS = 200;

export type DeviceStatus = "applied" | "pending" | "failed" | "offline" | "superseded" | "unknown";
export const STATUS_ORDER: readonly DeviceStatus[] = ["applied", "pending", "failed", "offline", "superseded", "unknown"];

export interface DeployTarget {
  email: string;
  revision: number | null;
}

export interface DeployDevice {
  email: string;
  deviceId: string;
  online: boolean | null;
  lastSeenAt: number;
  revision: number | null;
  targetRevision: number | null;
  state: string;
  applyStatus: string;
  failure?: ConfigFailure;
}

export interface DeployRow {
  target: DeployTarget;
  items: Array<{ device: DeployDevice; status: DeviceStatus }>;
}

export interface DeployModel {
  rows: DeployRow[];
  counts: Record<DeviceStatus, number>;
  none: number;
  total: number;
  legacy: boolean;
}

const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

/* 发布响应里的 targets → 每个邮箱的目标修订 */
export function buildTargets(emails: readonly string[], response: unknown): DeployTarget[] {
  const got = new Map<string, number>();
  const raw = response !== null && typeof response === "object" ? (response as { targets?: unknown }).targets : undefined;
  if (Array.isArray(raw)) {
    for (const x of raw as unknown[]) {
      if (x === null || typeof x !== "object") continue;
      const o = x as { email?: unknown; revision?: unknown };
      if (typeof o.email === "string" && isNum(o.revision) && o.revision >= 0) got.set(o.email.toLowerCase(), Math.floor(o.revision));
    }
  }
  return emails
    .map((email): DeployTarget => ({ email, revision: got.get(email.toLowerCase()) ?? null }))
    .sort((a, b) => a.email.localeCompare(b.email));
}

/* 只保留需要的字段并校验类型;丢弃连接明细(flows) */
export function cleanDevices(response: unknown): DeployDevice[] | null {
  if (response === null || typeof response !== "object") return null;
  const list = (response as { devices?: unknown }).devices;
  if (!Array.isArray(list)) return null;
  const out: DeployDevice[] = [];
  for (const item of list as unknown[]) {
    if (item === null || typeof item !== "object") continue;
    const d = item as Record<string, unknown>;
    if (typeof d.email !== "string") continue;
    out.push({
      email: d.email,
      deviceId: typeof d.deviceId === "string" ? d.deviceId : "",
      online: typeof d.online === "boolean" ? d.online : null,
      lastSeenAt: isNum(d.lastSeenAt) && d.lastSeenAt > 0 ? (d.lastSeenAt < 1e11 ? d.lastSeenAt * 1000 : d.lastSeenAt) : 0,
      revision: isNum(d.revision) ? d.revision : null,
      targetRevision: isNum(d.targetRevision) ? d.targetRevision : null,
      state: typeof d.state === "string" ? d.state : "",
      applyStatus: typeof d.applyStatus === "string" ? d.applyStatus : "",
      failure: readFailure(d.failure),
    });
  }
  return out;
}

/* 单台设备相对于目标修订 want 的状态 */
export function deviceStatus(d: DeployDevice, want: number | null): DeviceStatus {
  const as = d.applyStatus;
  if (as !== "applied" && as !== "pending" && as !== "failed" && as !== "offline") return "unknown";
  const tr = d.targetRevision;
  if (want !== null && tr !== null) {
    if (tr > want) return "superseded";
    if (tr < want) return as === "failed" ? "failed" : d.online === false || as === "offline" ? "offline" : "pending";
  }
  if (as === "applied" && want !== null && (d.revision === null || d.revision < want)) return "pending";
  return as;
}

export function deployModel(targets: readonly DeployTarget[], devices: readonly DeployDevice[]): DeployModel {
  const by = new Map<string, DeployDevice[]>();
  for (const d of devices) {
    const key = d.email.toLowerCase();
    const list = by.get(key);
    if (list) list.push(d);
    else by.set(key, [d]);
  }
  const counts: Record<DeviceStatus, number> = { applied: 0, pending: 0, failed: 0, offline: 0, superseded: 0, unknown: 0 };
  let none = 0;
  let total = 0;
  let legacy = false;
  const rows = targets.map((target): DeployRow => {
    const want = target.revision;
    if (want === null) legacy = true;
    const sorted = (by.get(target.email.toLowerCase()) ?? [])
      .slice()
      .sort((a, b) => b.lastSeenAt - a.lastSeenAt || a.deviceId.localeCompare(b.deviceId));
    const items = sorted.map((device) => {
      const status = deviceStatus(device, want !== null ? want : device.targetRevision);
      counts[status] += 1;
      if (status !== "superseded") total += 1;
      return { device, status };
    });
    if (!items.length) none += 1;
    return { target, items };
  });
  return { rows, counts, none, total, legacy };
}

export function clockText(ms: number): string {
  const d = new Date(ms);
  const z = (n: number): string => String(n).padStart(2, "0");
  return `${z(d.getHours())}:${z(d.getMinutes())}:${z(d.getSeconds())}`;
}

export const pollDelay = (fails: number): number => Math.min(POLL_MS * 2 ** Math.min(fails, 3), POLL_MAX_MS);
