// What the client keeps of its own traffic: a rolling rate series, hourly totals and the
// connection list native reports. Everything here is derived from the snapshots the client
// receives; nothing is fetched, nothing is written to disk, and nothing leaves the device.
//
// Chart points use UTC epoch milliseconds. Native intervals use a monotonic clock.
// Calendar views (week, month, today) use the user's local time zone.

import { batch, signal } from "nsh";
import type { NativeTraffic } from "dingo-native";
import { rateParts } from "./format";
import { sameList } from "./replies";

/** Bytes per second over the interval that ended at `at`. */
export interface Point {
  at: number;
  up: number;
  down: number;
}

/** Bytes moved in the UTC hour starting at `at`. */
export interface Hour {
  at: number;
  uploaded: number;
  downloaded: number;
}

export type FlowNetwork = "tcp" | "udp";
export type FlowStatus = "active" | "closed" | "blocked" | "failed" | "timeout";
const NETWORKS: readonly string[] = ["tcp", "udp"];
const STATUSES: readonly string[] = ["active", "closed", "blocked", "failed", "timeout"];

/**
 * One connection (or a group of identical ones). `endedAt` is 0 while it is active.
 * `network`, `status` and `latencyMs` come from native 1.3 and are absent from older ones; none is ever inferred
 * here. `latencyMs` is null (or absent) when native has no measurement.
 */
export interface FlowRow {
  id: string;
  startedAt: number;
  endedAt: number;
  domain: string;
  rule: string;
  policy: string;
  outbound: string;
  uploaded: number;
  downloaded: number;
  count: number;
  network?: FlowNetwork;
  status?: FlowStatus;
  latencyMs?: number | null;
}

/**
 * The optional 1.3 fields of a raw row, checked: a network or status outside its allowlist and a latency that is
 * not a finite non-negative number are left out, never guessed. Keys that are absent stay absent, so a 1.2 row
 * comes out unchanged. Used by the client's parser and by the flow view.
 */
export function flowDetail(raw: Record<string, unknown>): Pick<FlowRow, "network" | "status" | "latencyMs"> {
  const out: Pick<FlowRow, "network" | "status" | "latencyMs"> = {};
  if (typeof raw.network === "string" && NETWORKS.includes(raw.network)) out.network = raw.network as FlowNetwork;
  if (typeof raw.status === "string" && STATUSES.includes(raw.status)) out.status = raw.status as FlowStatus;
  if (typeof raw.latencyMs === "number" && Number.isFinite(raw.latencyMs) && raw.latencyMs >= 0) out.latencyMs = Math.round(raw.latencyMs);
  return out;
}

/** Whether two connection rows are the same row with the same figures. */
export function sameFlow(a: FlowRow, b: FlowRow): boolean {
  return (
    a.id === b.id &&
    a.startedAt === b.startedAt &&
    a.endedAt === b.endedAt &&
    a.domain === b.domain &&
    a.rule === b.rule &&
    a.policy === b.policy &&
    a.outbound === b.outbound &&
    a.uploaded === b.uploaded &&
    a.downloaded === b.downloaded &&
    a.count === b.count &&
    a.network === b.network &&
    a.status === b.status &&
    a.latencyMs === b.latencyMs
  );
}

/** Whether two hours are the same hour with the same bytes. */
export function sameHour(a: Hour, b: Hour): boolean {
  return a.at === b.at && a.uploaded === b.uploaded && a.downloaded === b.downloaded;
}

const sameFlows = (a: FlowRow[], b: FlowRow[]): boolean => sameList(a, b, sameFlow);
const sameHours = (a: Hour[], b: Hour[]): boolean => sameList(a, b, sameHour);

/** One status poll's worth of what native knows. Optional fields are absent when native predates them. */
export interface Sample {
  account: string | null;
  /** What else the figures belong to besides the account (the service in use): a change of it starts over, like another account. */
  scope?: string | null;
  state: string;
  /** Session totals in bytes, from the tunnel. */
  uploaded: number;
  downloaded: number;
  activeTcp?: number | null;
  hours?: Hour[] | null;
  flows?: FlowRow[] | null;
  partial?: boolean;
  /** When the tunnel session began (UTC ms), from the snapshot. A new value is a new session. */
  connectedAt?: number | null;
  /**
   * Native's sign-in session epoch. A different value (a sign-in again, even as the same account on the same
   * service) starts everything over: the counters, hours and connections of the session before are not this one's.
   * Absent or 0: native did not say, nothing is inferred.
   */
  epoch?: number;
}

/** How long the rate series is kept, and its hard size limit. */
export const SERIES_WINDOW_MS = 30 * 60 * 1000;
export const TRAFFIC_INTERVAL_MS = 500;
const SERIES_MAX = SERIES_WINDOW_MS / TRAFFIC_INTERVAL_MS + 1;
/** Hourly history is kept for this long (native persists 35 days). */
export const HOURS_KEPT_MS = 35 * 24 * 3600 * 1000;
const MIN_INTERVAL_MS = 250;
const DISPLAY_MS = 150;
const FRAME_MS = 50;
const STALE_MS = 2600;
const HOUR_MS = 3600 * 1000;

const KIB = 1024;
const MIB = KIB * KIB;

export type RateUnit = "B/s" | "KB/s" | "MB/s" | "GB/s";

interface Rate {
  up: number;
  down: number;
}

interface MeasuredRate extends Rate {
  upUnit: RateUnit;
  downUnit: RateUnit;
}

const ZERO: MeasuredRate = { up: 0, down: 0, upUnit: "B/s", downUnit: "B/s" };
const measured = signal(ZERO);
const pointsSignal = signal<Point[]>([]);
const peakSignal = signal(0);
const rateSignal = signal<Rate>(ZERO);
// Lists are written only when their content changed: a poll that brings the same hours or connections tells nobody.
const NO_FLOWS: FlowRow[] = [];
const hoursSignal = signal<Hour[]>([], { equals: sameHours });
const activeSignal = signal(0);
const flowsSignal = signal<FlowRow[]>(NO_FLOWS, { equals: sameFlows });
const partialSignal = signal(false);

// Native sample time is monotonic. Wall time is used only to place points and detect missing replies.
let trafficBaseline: (NativeTraffic & { receivedAt: number }) | null = null;
/** The session counters seen last, and when. */
let baseline: { at: number; up: number; down: number } | null = null;
let owner: string | null = null;
/** The `connectedAt` of the session being shown, and whether any live session has been seen since the last full reset. */
let session: number | null = null;
let sessionSeen = false;
/** Hours counted here from the tunnel's counters: what is shown until native sends its own. */
let localHours = new Map<number, { uploaded: number; downloaded: number }>();
/** `localHours` sorted and cut to the kept window, made again only when they or the hour changed. */
let localView: { key: number; hours: Hour[] } | null = null;
let nativeHours: Hour[] | null = null;
let scope: string | null = null;
/** The sign-in session epoch of the figures shown (0: none said). */
let seenEpoch = 0;
let frame: ReturnType<typeof setTimeout> | null = null;
let expiry: ReturnType<typeof setTimeout> | null = null;
let from: Rate = ZERO;
let startedAt = 0;

/** Bytes per second over the last intervals, newest last: for sparklines. Reactive. */
export function series(): Point[] {
  return pointsSignal();
}

/** Bytes per hour (UTC hour starts, oldest first), up to 35 days back. Reactive. */
export function hourly(): Hour[] {
  return hoursSignal();
}

/** Only the measured signal drives the native tray. */
export function measuredRates(): MeasuredRate {
  return measured();
}

export function rates(at?: number): Rate & { peak: number } {
  const value = at === undefined ? rateSignal() : displayAt(at);
  return { up: value.up, down: value.down, peak: peakSignal() };
}

/** Pick the first unit normally, then require a clear crossing in either direction. */
export function rateUnit(value: number, previous?: RateUnit): RateUnit {
  const r = nonNegative(value);
  const rise = previous ? 1.05 : 1;
  if (r >= (previous === "GB/s" ? 0.9 : rise) * MIB * KIB) return "GB/s";
  if (r >= (previous === "MB/s" || previous === "GB/s" ? 0.9 : rise) * MIB) return "MB/s";
  if (r >= (previous && previous !== "B/s" ? 0.9 : rise) * KIB) return "KB/s";
  return "B/s";
}

/** Open TCP connections right now, as native counts them (0 until it says). Reactive. */
export function activeTcp(): number {
  return activeSignal();
}

/** Live and recently closed connections, newest first as native sends them. Reactive. */
export function flows(): FlowRow[] {
  return flowsSignal();
}

/** Whether `flows()` is incomplete: native sampled or dropped rows. Reactive. */
export function partial(): boolean {
  return partialSignal();
}

/** Forgets everything. Called when the account changes, and by tests. */
export function resetTelemetry(): void {
  startSession();
  session = null;
  sessionSeen = false;
  localHours = new Map();
  localView = null;
  nativeHours = null;
  seenEpoch = 0;
  hoursSignal.set([]);
  activeSignal.set(0);
  flowsSignal.set(NO_FLOWS);
  partialSignal.set(false);
}

/** A new tunnel session: this session's waveform, peak and rate start over. Hours and connections are kept. */
function startSession(): void {
  baseline = null;
  resetTrafficBaseline();
  clearRate();
  pointsSignal.set([]);
  peakSignal.set(0);
}

/** Resume with a fresh pair of counters after a pause or a switch to status polling. */
export function resetTrafficBaseline(): void {
  trafficBaseline = null;
}

function clearRate(): void {
  if (frame !== null) clearTimeout(frame);
  if (expiry !== null) clearTimeout(expiry);
  frame = expiry = null;
  from = ZERO;
  measured.set(ZERO);
  rateSignal.set(ZERO);
}

function nonNegative(value: number): number {
  return Number.isFinite(value) && value > 0 ? value : 0;
}

function hourStart(ms: number): number {
  return Math.floor(ms / HOUR_MS) * HOUR_MS;
}

function localHoursSorted(now: number): Hour[] {
  const key = hourStart(now);
  if (localView !== null && localView.key === key) return localView.hours;
  const floor = key - HOURS_KEPT_MS;
  const hours = [...localHours.entries()]
    .filter(([at]) => at >= floor)
    .sort((a, b) => a[0] - b[0])
    .map(([at, v]) => ({ at, uploaded: v.uploaded, downloaded: v.downloaded }));
  localView = { key, hours };
  return hours;
}

/** `hours` without those before `floor`: the list itself (no copy) when none is. */
function within(hours: Hour[], floor: number): Hour[] {
  return hours.every((h) => h.at >= floor) ? hours : hours.filter((h) => h.at >= floor);
}

function displayAt(now: number): Rate {
  const target = measured();
  const elapsed = now - startedAt;
  if (elapsed >= STALE_MS) return ZERO;
  if (elapsed >= DISPLAY_MS) return target;
  const remaining = (1 - Math.max(0, elapsed) / DISPLAY_MS) ** 2;
  return {
    up: target.up + (from.up - target.up) * remaining,
    down: target.down + (from.down - target.down) * remaining,
  };
}

function animate(): void {
  const now = Date.now();
  const shown = displayAt(now);
  rateSignal.set(shown);
  const left = DISPLAY_MS - (now - startedAt);
  frame = left > 0 ? setTimeout(animate, Math.min(FRAME_MS, left)) : null;
}

function transitionStart(current: number, target: number, oldUnit: RateUnit, unit: RateUnit): number {
  if (target < current && oldUnit !== unit) return target;
  return rateParts(current, unit).n === rateParts(target, unit).n ? target : current;
}

function showRate(up: number, down: number, now: number): void {
  const previous = measured();
  if (expiry !== null) clearTimeout(expiry);
  expiry = up || down ? setTimeout(clearRate, STALE_MS) : null;
  if (previous.up === up && previous.down === down) {
    // A steady reading renews freshness without publishing animation frames.
    startedAt = now;
    from = previous;
    return;
  }

  if (frame !== null) clearTimeout(frame);
  const current = displayAt(now);
  const upUnit = rateUnit(up, previous.up ? previous.upUnit : undefined);
  const downUnit = rateUnit(down, previous.down ? previous.downUnit : undefined);
  // Never scroll through an enormous number in a newly selected smaller unit.
  from = {
    up: transitionStart(current.up, up, previous.upUnit, upUnit),
    down: transitionStart(current.down, down, previous.downUnit, downUnit),
  };
  startedAt = now;
  const target = { up, down, upUnit, downUnit };
  measured.set(target);
  if (from.up === up && from.down === down) {
    rateSignal.set(target);
    frame = null;
  } else {
    rateSignal.set(from);
    frame = setTimeout(animate, FRAME_MS);
  }
}

function appendRate(at: number, up: number, down: number): void {
  const points = pointsSignal();
  let drop = Math.max(0, points.length + 1 - SERIES_MAX);
  while (drop < points.length && points[drop].at < at - SERIES_WINDOW_MS) drop++;
  const next = points.slice(drop);
  next.push({ at, up, down });
  const peak = peakSignal();
  const lostPeak = drop > 0 && points.slice(0, drop).some((p) => p.down === peak);
  batch(() => {
    peakSignal.set(lostPeak ? next.reduce((max, p) => Math.max(max, p.down), 0) : Math.max(peak, down));
    pointsSignal.set(next);
    showRate(up, down, at);
  });
}

/** A read-only sample never updates the full snapshot, hourly counters or flow history. */
export function recordTraffic(sample: NativeTraffic, now = Date.now()): void {
  if (sample.connectedAt !== session || sample.sessionEpoch !== seenEpoch) return;
  if (![sample.sampledAt, sample.uploaded, sample.downloaded].every((n) => Number.isSafeInteger(n) && n >= 0)) return;
  const previous = trafficBaseline;
  if (previous && sample.sampledAt - previous.sampledAt < MIN_INTERVAL_MS) return;
  trafficBaseline = { ...sample, receivedAt: now };
  if (!previous) return;
  const elapsed = sample.sampledAt - previous.sampledAt;
  if (elapsed > STALE_MS || sample.uploaded < previous.uploaded || sample.downloaded < previous.downloaded) return;
  appendRate(now, (sample.uploaded - previous.uploaded) * 1000 / elapsed, (sample.downloaded - previous.downloaded) * 1000 / elapsed);
}

/**
 * Takes one poll's result. The caller passes the time it received it (`now`, UTC ms).
 * Rates come from the change of the tunnel's session counters between polls; a counter that
 * went down means a new session, whose bytes all count. A new `connectedAt` starts the session's
 * waveform, peak and rate over; once the tunnel stops the last waveform stays until the next session.
 */
export function record(sample: Sample, now: number = Date.now()): void {
  const account = sample.account;
  const place = sample.scope ?? null;
  if (account !== owner || (sample.scope !== undefined && place !== scope)) {
    owner = account;
    scope = place;
    resetTelemetry();
  }
  const epoch = typeof sample.epoch === "number" && Number.isSafeInteger(sample.epoch) && sample.epoch > 0 ? sample.epoch : 0;
  if (epoch > 0) {
    if (seenEpoch > 0 && epoch !== seenEpoch) resetTelemetry();
    seenEpoch = epoch;
  }

  const up = nonNegative(sample.uploaded);
  const down = nonNegative(sample.downloaded);
  const live = sample.state === "connected" || sample.state === "disconnecting";

  if (live) {
    const began = typeof sample.connectedAt === "number" && sample.connectedAt > 0 ? sample.connectedAt : null;
    if (began !== null) {
      if (session !== null && session !== began) startSession();
      session = began;
    }
    sessionSeen = true;
  }

  if (baseline === null) {
    baseline = { at: now, up, down };
  } else if (now - baseline.at >= MIN_INTERVAL_MS) {
    const dt = (now - baseline.at) / 1000;
    const du = live ? (up >= baseline.up ? up - baseline.up : up) : 0;
    const dd = live ? (down >= baseline.down ? down - baseline.down : down) : 0;
    baseline = { at: now, up, down };
    if (du > 0 || dd > 0) {
      const at = hourStart(now);
      const bin = localHours.get(at) ?? { uploaded: 0, downloaded: 0 };
      bin.uploaded += du;
      bin.downloaded += dd;
      localHours.set(at, bin);
      localView = null;
    }
    // Older hosts and missed traffic reads fall back to the ordinary status cadence.
    if (trafficBaseline && now - trafficBaseline.receivedAt >= 3 * TRAFFIC_INTERVAL_MS) resetTrafficBaseline();
    if ((live || !sessionSeen) && !trafficBaseline && dt * 1000 <= STALE_MS) {
      appendRate(now, du / dt, dd / dt);
    }
  }
  if (!live) {
    resetTrafficBaseline();
    clearRate();
  }

  if (sample.hours !== undefined) nativeHours = sample.hours;
  const floor = hourStart(now) - HOURS_KEPT_MS;
  hoursSignal.set(nativeHours !== null ? within(nativeHours, floor) : localHoursSorted(now));
  activeSignal.set(Math.floor(nonNegative(sample.activeTcp ?? 0)));
  flowsSignal.set(sample.flows ?? NO_FLOWS);
  partialSignal.set(sample.partial === true);
}

// ── Calendar views ─────────────────────────────────────────────────────────────

/** A day as `20260317`, in local time. */
function dayKey(d: Date): number {
  return d.getFullYear() * 10000 + (d.getMonth() + 1) * 100 + d.getDate();
}

/** What the heat maps and totals are made of: local hours and days, summed from `Hour`s. */
function binHours(hours: readonly Hour[]): { perHour: Map<number, number>; perDay: Map<number, number> } {
  const perHour = new Map<number, number>();
  const perDay = new Map<number, number>();
  for (const h of hours) {
    const d = new Date(h.at);
    const bytes = nonNegative(h.uploaded) + nonNegative(h.downloaded);
    const day = dayKey(d);
    const key = day * 100 + d.getHours();
    perHour.set(key, (perHour.get(key) ?? 0) + bytes);
    perDay.set(day, (perDay.get(day) ?? 0) + bytes);
  }
  return { perHour, perDay };
}

/** The Monday-first position of a local date in its week (0 = Monday … 6 = Sunday). */
export function weekdayIndex(d: Date): number {
  return (d.getDay() + 6) % 7;
}

/** One cell of the week heat map. `bytes` is null for hours that have not happened yet. */
export interface WeekCell {
  /** Weekday index, 0 = Monday. */
  day: number;
  /** Local hour of day, 0–23. */
  hour: number;
  bytes: number | null;
  now: boolean;
}

export interface WeekGrid {
  /** Seven rows (Monday first) of 24 cells. */
  rows: WeekCell[][];
  /** The largest cell, 0 when the week is empty. */
  max: number;
  /** The busiest cell, or null when the week is empty. */
  peak: { day: number; hour: number; bytes: number } | null;
}

/** This (local, Monday-first) week by hour. */
export function weekGrid(hours: readonly Hour[], now: number = Date.now()): WeekGrid {
  const today = new Date(now);
  const monday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - weekdayIndex(today));
  const { perHour } = binHours(hours);
  const rows: WeekCell[][] = [];
  let max = 0;
  let peak: WeekGrid["peak"] = null;
  for (let day = 0; day < 7; day += 1) {
    const row: WeekCell[] = [];
    for (let hour = 0; hour < 24; hour += 1) {
      const start = new Date(monday.getFullYear(), monday.getMonth(), monday.getDate() + day, hour);
      const future = start.getTime() > now;
      const bytes = future ? null : (perHour.get(dayKey(start) * 100 + start.getHours()) ?? 0);
      const isNow = day === weekdayIndex(today) && hour === today.getHours();
      row.push({ day, hour, bytes, now: isNow });
      if (bytes !== null && bytes > max) {
        max = bytes;
        peak = { day, hour, bytes };
      }
    }
    rows.push(row);
  }
  return { rows, max, peak };
}

/** One day of the month grid; `day` is 0 for the blanks before the 1st. `bytes` is null for days to come. */
export interface MonthCell {
  day: number;
  bytes: number | null;
  now: boolean;
}

export interface MonthGrid {
  /** 1–12. */
  month: number;
  /** Blanks first (the month starts on a Monday-first column), then every day. */
  cells: MonthCell[];
  max: number;
  /** Days up to today with any traffic. */
  activeDays: number;
  total: number;
}

/** The current local month by day. */
export function monthGrid(hours: readonly Hour[], now: number = Date.now()): MonthGrid {
  const today = new Date(now);
  const year = today.getFullYear();
  const month = today.getMonth();
  const days = new Date(year, month + 1, 0).getDate();
  const lead = weekdayIndex(new Date(year, month, 1));
  const { perDay } = binHours(hours);
  const cells: MonthCell[] = [];
  for (let i = 0; i < lead; i += 1) cells.push({ day: 0, bytes: null, now: false });
  let max = 0;
  let total = 0;
  let activeDays = 0;
  for (let day = 1; day <= days; day += 1) {
    const future = day > today.getDate();
    const bytes = future ? null : (perDay.get(year * 10000 + (month + 1) * 100 + day) ?? 0);
    if (bytes !== null) {
      total += bytes;
      if (bytes > max) max = bytes;
      if (bytes > 0) activeDays += 1;
    }
    cells.push({ day, bytes, now: day === today.getDate() });
  }
  return { month: month + 1, cells, max, activeDays, total };
}

/** Bytes moved today and this month (local time), up and down together. */
export function totals(hours: readonly Hour[], now: number = Date.now()): { today: number; month: number } {
  const d = new Date(now);
  const today = dayKey(d);
  const monthStart = d.getFullYear() * 10000 + (d.getMonth() + 1) * 100;
  const { perDay } = binHours(hours);
  let dayTotal = 0;
  let monthTotal = 0;
  for (const [day, bytes] of perDay) {
    if (day > monthStart && day <= today) monthTotal += bytes;
    if (day === today) dayTotal += bytes;
  }
  return { today: dayTotal, month: monthTotal };
}
