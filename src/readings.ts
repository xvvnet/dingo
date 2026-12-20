// Reading what native sends, without trusting it: numbers, text and the lists of hours and connections, each
// clipped to what the UI keeps. Pure, so it is tested on its own (Replies.test.tsx).

import { reuse } from "./replies";
import { flowDetail, sameFlow, sameHour, type FlowRow, type Hour } from "./telemetry";

export function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

export function count(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0;
}

/** The most connection rows native may send, and the oldest hour it may name, as far as the UI keeps them. */
export const MAX_FLOWS = 2000;
export const MAX_HOURS = 24 * 36;
const MAX_TEXT = 256;
/** A server address may be up to 2048 bytes, so it is never cut at MAX_TEXT. */
export const MAX_URL = 2048;

export function clip(value: unknown, max = MAX_TEXT): string {
  return typeof value === "string" ? Array.from(value).slice(0, max).join("") : "";
}

function readHour(item: unknown): Hour | null {
  if (typeof item !== "object" || item === null) return null;
  const h = item as Record<string, unknown>;
  const at = count(h.at);
  return at > 0 ? { at, uploaded: count(h.uploaded), downloaded: count(h.downloaded) } : null;
}

/**
 * `hours` from native: oldest first, one entry per hour. Anything that is not a list reads as absent. Native sends
 * them in order, which is checked on the way; only a list that is not is sorted. Equal to `previous`, it is `previous`.
 */
export function parseHours(value: unknown, previous: Hour[] | null): Hour[] | null {
  if (!Array.isArray(value)) return null;
  let rows: Hour[] = [];
  let ordered = true;
  for (const item of value) {
    const hour = readHour(item);
    if (hour === null) continue;
    if (rows.length > 0 && hour.at <= rows[rows.length - 1].at) {
      ordered = false;
      break;
    }
    rows.push(hour);
  }
  if (!ordered) {
    const byHour = new Map<number, Hour>();
    for (const item of value) {
      const hour = readHour(item);
      if (hour !== null) byHour.set(hour.at, hour);
    }
    rows = [...byHour.values()].sort((a, b) => a.at - b.at);
  }
  return reuse(rows.length > MAX_HOURS ? rows.slice(-MAX_HOURS) : rows, previous, sameHour);
}

/** `flows` from native, in the order it sent them (newest first). Rows without an id are dropped. Equal to `previous`, it is `previous`. */
export function parseFlows(value: unknown, previous: FlowRow[] | null): FlowRow[] | null {
  if (!Array.isArray(value)) return null;
  const rows: FlowRow[] = [];
  for (const item of value) {
    if (rows.length >= MAX_FLOWS) break;
    if (typeof item !== "object" || item === null) continue;
    const f = item as Record<string, unknown>;
    const id = text(f.id);
    if (id === null) continue;
    rows.push({
      id: clip(id),
      startedAt: count(f.startedAt),
      endedAt: count(f.endedAt),
      domain: clip(f.domain),
      rule: clip(f.rule),
      policy: clip(f.policy),
      outbound: clip(f.outbound),
      uploaded: count(f.uploaded),
      downloaded: count(f.downloaded),
      count: Math.max(1, Math.floor(count(f.count))),
      ...flowDetail(f),
    });
  }
  return reuse(rows, previous, sameFlow);
}
