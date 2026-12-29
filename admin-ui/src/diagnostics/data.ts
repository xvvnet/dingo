import { arr, infoText } from "../management/data";

/** Defensive readers for the logs and diagnostics endpoints. All times are Unix milliseconds. */

export const LEVELS = ["error", "warn", "debug"] as const;
export type Level = (typeof LEVELS)[number];

export const KINDS = ["health", "node", "all", "dns", "current", "download"] as const;
export type Kind = (typeof KINDS)[number];

export interface LogEntry {
  email: string;
  deviceId: string;
  at: number;
  level: Level | "";
  module: string;
  code: string;
  connectionId: string;
  /** Any further fields the device reported, as bounded plain text. */
  extra: Array<[string, string]>;
}

export interface DiagnosticResult {
  node: string;
  group: string;
  protocol: string;
  ok: boolean;
  latencyMs: number | null;
  checkedAt: number | null;
  bytes: number | null;
  durationMs: number | null;
  reason: string;
}

const record = (x: unknown): Record<string, unknown> | null =>
  x && typeof x === "object" && !Array.isArray(x) ? (x as Record<string, unknown>) : null;
const amount = (x: unknown): number | null => (typeof x === "number" && Number.isFinite(x) && x >= 0 ? x : null);
/** Identifiers are matched exactly by the server, so they are only bounded, never rewritten. */
const id = (x: unknown, max: number): string => (typeof x === "string" ? x.slice(0, max) : "");

const LOG_KEYS = new Set(["email", "deviceId", "at", "level", "module", "code", "connectionId"]);

export function readLogs(raw: unknown): { total: number; logs: LogEntry[] } {
  const body = record(raw);
  const logs: LogEntry[] = [];
  for (const item of arr(body?.logs).slice(0, 500)) {
    const r = record(item);
    if (!r) continue;
    const extra: Array<[string, string]> = [];
    for (const [key, value] of Object.entries(r)) {
      if (LOG_KEYS.has(key) || /device_?id/i.test(key) || value == null || extra.length >= 24) continue;
      const text = infoText(typeof value === "object" ? JSON.stringify(value) : value, 500);
      if (text) extra.push([infoText(key, 40), text]);
    }
    logs.push({
      email: id(r.email, 254),
      deviceId: id(r.deviceId, 64),
      at: amount(r.at) ?? 0,
      level: LEVELS.find((level) => level === r.level) ?? "",
      module: infoText(r.module, 80),
      code: infoText(r.code, 120),
      connectionId: id(r.connectionId, 80),
      extra,
    });
  }
  return { total: amount(body?.total) ?? 0, logs };
}

/** Rows the engine never tried: neither a success nor a failure. */
export const untested = (r: DiagnosticResult) => !r.ok && (r.reason === "not_measured" || r.reason === "not_run");

/** When the row was measured, or null. Rows without a measurement carry the time they were written. */
export const measuredAt = (r: DiagnosticResult) =>
  untested(r) || (!r.ok && r.reason === "marked_down") ? null : r.checkedAt || null;

/** The engine's marker that rows were left out; it describes no node. */
export const isTruncation = (r: DiagnosticResult) => !r.ok && !r.node && r.reason === "truncated";

/** Null when the body is not a diagnostics reply at all. */
export function readResults(raw: unknown): DiagnosticResult[] | null {
  const list = record(raw)?.results;
  if (!Array.isArray(list)) return null;
  const out: DiagnosticResult[] = [];
  for (const item of list.slice(0, 2000)) {
    const r = record(item);
    if (!r) continue;
    out.push({
      node: id(r.node, 200),
      group: infoText(r.group, 120),
      protocol: infoText(r.protocol, 40),
      ok: r.ok === true,
      latencyMs: amount(r.latencyMs),
      checkedAt: amount(r.checkedAt),
      bytes: amount(r.bytes),
      durationMs: amount(r.durationMs),
      reason: infoText(r.reason, 300),
    });
  }
  return out;
}
