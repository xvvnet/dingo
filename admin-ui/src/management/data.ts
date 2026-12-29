import { qs, shortId } from "../format";
import { readFailure, type ConfigFailure } from "../failure";

export { qs, shortId };

/** Defensive readers for what the admin API returns. Server text is only ever shown as plain text and bounded. */

export const arr = (x: unknown): unknown[] => (Array.isArray(x) ? x : []);
export const n0 = (x: unknown): number => {
  const n = Number(x);
  return Number.isFinite(n) && n > 0 ? n : 0;
};
export const str = (x: unknown, max = 256): string => (typeof x === "string" ? (x.length > max ? x.slice(0, max) : x) : "");
const isRecord = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);

export function initial(email: unknown): string {
  const c = Array.from(String(email ?? "?").trim())[0];
  return c ? c.toUpperCase() : "?";
}

export function isAbort(e: unknown): boolean {
  return !!e && typeof e === "object" && (e as { name?: unknown }).name === "AbortError";
}

export function errorText(e: unknown, fallback: string): string {
  return e instanceof Error && e.message ? e.message : fallback;
}

/* ── device info (reported by the client: optional, untrusted) ── */

const INFO_KEYS = ["name", "model", "modelId", "os", "osVersion", "arch", "appVersion"] as const;
export type InfoKey = (typeof INFO_KEYS)[number];
export interface DeviceInfoView extends Record<InfoKey, string> {
  extra: Array<[string, string]>;
}

/** Strips control, bidi and zero-width characters, collapses whitespace and bounds the length. */
export function infoText(v: unknown, max = 64): string {
  let s: unknown = v;
  if (typeof s === "number" && Number.isFinite(s)) s = String(s);
  else if (typeof s === "boolean") s = s ? "true" : "false";
  if (typeof s !== "string") return "";
  return s
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

export function readDeviceInfo(raw: unknown): DeviceInfoView | null {
  if (!isRecord(raw)) return null;
  const out = { extra: [] as Array<[string, string]> } as DeviceInfoView;
  let any = false;
  for (const k of INFO_KEYS) {
    out[k] = infoText(raw[k], k === "name" ? 80 : 64);
    if (out[k]) any = true;
  }
  const known = new Set<string>(INFO_KEYS);
  for (const k of Object.keys(raw).filter((key) => !known.has(key)).slice(0, 16)) {
    const value = infoText(raw[k], 160);
    const key = infoText(k, 32);
    if (value && key) { out.extra.push([key, value]); any = true; }
  }
  return any ? out : null;
}

/* ── /devices ── */

export interface DeviceRow {
  deviceId: string;
  createdAt: number;
  lastSeenAt: number | null;
  revoked: boolean;
  info: DeviceInfoView | null;
}

/** Active devices first, then the most recently seen. */
export function readDevices(raw: unknown): DeviceRow[] {
  const list = isRecord(raw) ? arr(raw.devices) : [];
  const rows: DeviceRow[] = [];
  for (const d of list) {
    if (!isRecord(d) || typeof d.deviceId !== "string" || !d.deviceId) continue;
    rows.push({
      deviceId: str(d.deviceId, 64),
      createdAt: n0(d.createdAt),
      lastSeenAt: n0(d.lastSeenAt) || null,
      revoked: d.revoked === true,
      info: readDeviceInfo(d.deviceInfo),
    });
  }
  return rows.sort((a, b) => Number(a.revoked) - Number(b.revoked) || (b.lastSeenAt ?? 0) - (a.lastSeenAt ?? 0));
}

/* ── /live (online and deployment status only) ── */

export const APPLY_STATUS = ["applied", "pending", "failed", "offline"] as const;
export type ApplyStatus = (typeof APPLY_STATUS)[number];
export interface LiveDevice {
  /** Lower-cased; "" when the server did not say. */
  email: string;
  deviceId: string;
  /** VPN state as the client reported it. */
  state: string;
  online: boolean;
  revision: number;
  target: number;
  apply: ApplyStatus | "";
  failure?: ConfigFailure;
}

export function readLive(raw: unknown): LiveDevice[] {
  const list = isRecord(raw) ? arr(raw.devices) : [];
  const out: LiveDevice[] = [];
  for (const d of list) {
    if (!isRecord(d) || typeof d.deviceId !== "string" || !d.deviceId) continue;
    const apply = (APPLY_STATUS as readonly string[]).includes(d.applyStatus as string) ? (d.applyStatus as ApplyStatus) : "";
    out.push({ email: str(d.email, 254).toLowerCase(), deviceId: str(d.deviceId, 64), state: str(d.state, 24), online: d.online === true, revision: n0(d.revision), target: n0(d.targetRevision), apply, failure: readFailure(d.failure) });
  }
  return out;
}

/* ── /stats for one user ── */

export interface Usage {
  uploaded: number;
  downloaded: number;
  activeDevices: number;
}

export function readUsage(raw: unknown): Usage {
  const r = isRecord(raw) ? raw : {};
  return { uploaded: n0(r.uploaded), downloaded: n0(r.downloaded), activeDevices: n0(r.activeDevices) };
}
