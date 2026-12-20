import { DAY, HOUR, MIN, hm, pad2 } from "./format";
import type { MsgKey } from "./i18n";
import { arr, n0, type PresetKey, type StatsResponse, type TimeRange } from "./types";

export interface PresetDef {
  readonly k: PresetKey;
  readonly ms: number;
  readonly live?: boolean;
}

export const PRESETS: readonly PresetDef[] = [
  { k: "1h", ms: HOUR, live: true },
  { k: "24h", ms: DAY },
  { k: "7d", ms: 7 * DAY },
  { k: "30d", ms: 30 * DAY },
];

export const BUCKETS: readonly number[] = [
  10_000,
  30_000,
  MIN,
  2 * MIN,
  5 * MIN,
  10 * MIN,
  15 * MIN,
  30 * MIN,
  HOUR,
  2 * HOUR,
  3 * HOUR,
  6 * HOUR,
  12 * HOUR,
  DAY,
];

export interface PlainWindow {
  from: number;
  to: number;
}

export interface BucketWindow extends PlainWindow {
  bucket: number;
  gridFrom: number;
  gridTo: number;
}

export interface ChartSeriesData {
  from: number;
  to: number;
  t0: number;
  t1: number;
  bucket: number;
  downB: number[];
  upB: number[];
  down: number[];
  up: number[];
}

export function getPreset(k: string | undefined): PresetDef | null {
  if (!k) return null;
  for (const p of PRESETS) {
    if (p.k === k) return p;
  }
  return null;
}

export function isPresetKey(k: string | undefined): k is PresetKey {
  return getPreset(k) !== null;
}

export function isLiveRange(range: TimeRange): boolean {
  const p = range.preset ? getPreset(range.preset) : null;
  return Boolean(p?.live);
}

export function pickBucket(span: number): number {
  for (const b of BUCKETS) {
    if (span / b <= 180) return b;
  }
  return DAY;
}

export function plainWindow(range: TimeRange, now?: number): PlainWindow {
  if (range.preset) {
    const p = getPreset(range.preset);
    const to = now == null ? Date.now() : now;
    return { from: to - (p ? p.ms : DAY), to: to + 1 };
  }
  return { from: range.from, to: range.to };
}

export function windowOf(range: TimeRange, now?: number): BucketWindow {
  const p = range.preset ? getPreset(range.preset) : null;
  const w = plainWindow(range, now);
  const bucket = pickBucket(p ? p.ms : w.to - w.from);
  const gridFrom = Math.floor(w.from / bucket) * bucket;
  const gridTo = Math.max(gridFrom + bucket, Math.ceil(w.to / bucket) * bucket);
  return { from: w.from, to: w.to, bucket, gridFrom, gridTo };
}

export function buildSeries(r: StatsResponse, w: BucketWindow, now = Date.now()): ChartSeriesData {
  const gf = w.gridFrom;
  const count = Math.max(1, Math.round((w.gridTo - gf) / w.bucket));
  const downB = new Array<number>(count).fill(0);
  const upB = new Array<number>(count).fill(0);
  for (const p of arr<{ at?: unknown; downloaded?: unknown; uploaded?: unknown }>(r.series)) {
    const idx = Math.floor((Number(p.at) - gf) / w.bucket);
    if (idx >= 0 && idx < count) {
      downB[idx] += n0(p.downloaded);
      upB[idx] += n0(p.uploaded);
    }
  }
  const secs = (i: number): number => {
    const at = gf + i * w.bucket;
    const start = Math.max(at, w.from);
    const end = Math.min(at + w.bucket, w.to, Math.max(now, at + w.bucket / 2));
    return Math.max(1, (end - start) / 1000);
  };
  return {
    from: gf,
    to: w.gridTo,
    t0: w.from,
    t1: w.to,
    bucket: w.bucket,
    downB,
    upB,
    down: downB.map((v, i) => v / secs(i)),
    up: upB.map((v, i) => v / secs(i)),
  };
}

export function localInput(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${hm(d)}`;
}

export function validateCustomRange(fromRaw: string, toRaw: string): { ok: true; from: number; to: number } | { ok: false; errorKey: MsgKey } {
  const from = new Date(fromRaw).getTime();
  const to = new Date(toRaw).getTime();
  if (!Number.isFinite(from) || !Number.isFinite(to)) return { ok: false, errorKey: "rg.invalid" };
  if (to <= from) return { ok: false, errorKey: "rg.order" };
  if (to - from > 400 * DAY) return { ok: false, errorKey: "rg.long" };
  return { ok: true, from, to };
}

export function rangeToParams(range: TimeRange): Record<string, string> {
  if (range.preset) {
    return { range: range.preset, from: "", to: "" };
  }
  return { range: "", from: String(range.from), to: String(range.to) };
}

export function parseRangeParams(params: Record<string, string>): TimeRange | null {
  const rawFrom = params.from;
  const rawTo = params.to;
  if (rawFrom && rawTo) {
    const f = Number(rawFrom);
    const t = Number(rawTo);
    if (Number.isFinite(f) && Number.isFinite(t) && f >= 0 && t > f) {
      return { from: f, to: t };
    }
  }
  const presetCandidate = params.range || params.preset;
  if (isPresetKey(presetCandidate)) {
    return { preset: presetCandidate };
  }
  return null;
}
