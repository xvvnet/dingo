// What the client keeps of its own traffic: a rolling rate series, hourly totals and the
// connection list native reports. Everything here is derived from the snapshots the client
// receives; nothing is fetched, nothing is written to disk, and nothing leaves the device.
//
// Time is UTC epoch milliseconds throughout. Calendar views (week, month, today) are cut in the
// user's local time zone.

import { signal } from "nsh";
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
const SERIES_MAX = 1800;
/** Hourly history is kept for this long (native persists 35 days). */
export const HOURS_KEPT_MS = 35 * 24 * 3600 * 1000;
/** Two samples closer than this are one: the second waits for the next poll. */
const MIN_INTERVAL_MS = 250;
/** Stable targets use this many of the newest raw intervals. */
const TARGET_INTERVALS = 5;
/** A live display approaches a new target over roughly this long. */
const DISPLAY_RISE_MS = 1400;
const DISPLAY_FALL_MS = 900;
/** A stopped connection should visibly settle much faster than a normal poll. */
const DISPLAY_STOP_MS = 350;
/** Do not keep showing the last rate indefinitely when polling has gone quiet. */
const DISPLAY_STALE_MS = 2600;
/** Cap the reactive rate signal to a useful visual cadence while it is moving. */
export const RATE_DISPLAY_FRAME_MS = 50;
const DISPLAY_SETTLE_RATIO = 0.002;
const DISPLAY_SETTLE_ABS = 1;
const HOUR_MS = 3600 * 1000;

const KIB = 1024;
const MIB = KIB * KIB;

/** Units used by a rate formatter. */
export type RateUnit = "B/s" | "KB/s" | "MB/s";

interface Entry extends Point {
  /** Seconds the interval lasted. */
  dt: number;
}

interface Rate {
  up: number;
  down: number;
}

interface DisplayTransition {
  from: Rate;
  target: Rate;
  startedAt: number;
  responseMs: Rate;
  stop: boolean;
  lastPollAt: number | null;
  live: boolean;
}

const pointsSignal = signal<Point[]>([]);
const peakSignal = signal(0);
const rateSignal = signal({ up: 0, down: 0 });
// Lists are written only when their content changed: a poll that brings the same hours or connections tells nobody.
const NO_FLOWS: FlowRow[] = [];
const hoursSignal = signal<Hour[]>([], { equals: sameHours });
const activeSignal = signal(0);
const flowsSignal = signal<FlowRow[]>(NO_FLOWS, { equals: sameFlows });
const partialSignal = signal(false);

let entries: Entry[] = [];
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
let rateFrame: number | null = null;
let lastRateFrameAt: number | null = null;
let display: DisplayTransition = {
  from: { up: 0, down: 0 },
  target: { up: 0, down: 0 },
  startedAt: 0,
  responseMs: { up: 0, down: 0 },
  stop: false,
  lastPollAt: null,
  live: false,
};

/** Bytes per second over the last intervals, newest last: for sparklines. Reactive. */
export function series(): Point[] {
  return pointsSignal();
}

/** Bytes per hour (UTC hour starts, oldest first), up to 35 days back. Reactive. */
export function hourly(): Hour[] {
  return hoursSignal();
}

/** The current display rates in bytes per second, and the highest raw rate in the retained series. Reactive. */
export function rates(at: number = Date.now()): { up: number; down: number; peak: number } {
  rateSignal();
  const shown = displayRateAt(at);
  return { up: shown.up, down: shown.down, peak: peakSignal() };
}

/**
 * Chooses a rate unit with hysteresis around each boundary. Pass the unit currently shown so a value that moves
 * around a boundary does not make the formatter switch back and forth. The first call uses the usual binary units.
 */
export function rateUnit(bytesPerSecond: number, previous: RateUnit = "B/s"): RateUnit {
  const value = nonNegative(bytesPerSecond);
  if (previous === "MB/s") return value >= 0.9 * MIB ? "MB/s" : value >= 0.9 * KIB ? "KB/s" : "B/s";
  if (previous === "KB/s") return value >= 1.05 * MIB ? "MB/s" : value >= 0.9 * KIB ? "KB/s" : "B/s";
  if (value >= 1.05 * MIB) return "MB/s";
  if (value >= 1.05 * KIB) return "KB/s";
  return "B/s";
}

/** Whether a moving rate signal may publish another visual update at `now`. */
export function rateFrameDue(lastAt: number | null, now: number): boolean {
  return lastAt === null || now - lastAt >= RATE_DISPLAY_FRAME_MS;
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
  stopRateFrame();
  entries = [];
  baseline = null;
  session = null;
  sessionSeen = false;
  localHours = new Map();
  localView = null;
  nativeHours = null;
  seenEpoch = 0;
  lastRateFrameAt = null;
  pointsSignal.set([]);
  peakSignal.set(0);
  rateSignal.set({ up: 0, down: 0 });
  display = zeroDisplay();
  hoursSignal.set([]);
  activeSignal.set(0);
  flowsSignal.set(NO_FLOWS);
  partialSignal.set(false);
}

/** A new tunnel session: this session's waveform, peak and rate start over. Hours and connections are kept. */
function startSession(): void {
  stopRateFrame();
  entries = [];
  baseline = null;
  pointsSignal.set([]);
  peakSignal.set(0);
  rateSignal.set({ up: 0, down: 0 });
  display = zeroDisplay();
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

function lowerMedian(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor((sorted.length - 1) / 2)];
}

function stableTarget(): Rate {
  const recent = entries.slice(-TARGET_INTERVALS);
  return {
    up: lowerMedian(recent.map((entry) => entry.up)),
    down: lowerMedian(recent.map((entry) => entry.down)),
  };
}

function zeroDisplay(): DisplayTransition {
  return {
    from: { up: 0, down: 0 },
    target: { up: 0, down: 0 },
    startedAt: 0,
    responseMs: { up: 0, down: 0 },
    stop: false,
    lastPollAt: null,
    live: false,
  };
}

function stopRateFrame(): void {
  if (rateFrame !== null) cancelAnimationFrame(rateFrame);
  rateFrame = null;
}

function clamp01(value: number): number {
  return Math.min(1, Math.max(0, value));
}

function mix(from: number, target: number, amount: number): number {
  return from + (target - from) * amount;
}

function settled(from: number, target: number): boolean {
  return Math.abs(from - target) <= Math.max(DISPLAY_SETTLE_ABS, Math.max(from, target) * DISPLAY_SETTLE_RATIO);
}

function smoothStep(amount: number): number {
  return amount * amount * (3 - 2 * amount);
}

function approach(from: number, target: number, elapsed: number, responseMs: number, stop: boolean): number {
  if (settled(from, target)) return target;
  if (stop) {
    const progress = clamp01(elapsed / responseMs);
    return mix(from, target, smoothStep(progress));
  }
  if (elapsed >= responseMs * 4) return target;
  const amount = 1 - Math.exp(-Math.max(0, elapsed) / responseMs);
  return mix(from, target, amount);
}

function displayRateAt(now: number): Rate {
  const elapsed = Math.max(0, now - display.startedAt);
  let up = approach(display.from.up, display.target.up, elapsed, display.responseMs.up, display.stop);
  let down = approach(display.from.down, display.target.down, elapsed, display.responseMs.down, display.stop);
  if (display.live && display.lastPollAt !== null && now > display.lastPollAt + DISPLAY_STALE_MS) {
    const decay = clamp01((now - display.lastPollAt - DISPLAY_STALE_MS) / DISPLAY_STOP_MS);
    const factor = 1 - smoothStep(decay);
    up *= factor;
    down *= factor;
  }
  return { up, down };
}

function publishDisplayRate(now: number): void {
  const next = displayRateAt(now);
  const current = rateSignal();
  if (current.up !== next.up || current.down !== next.down) rateSignal.set(next);
}

function rateFrameNeeded(now: number): boolean {
  const shown = displayRateAt(now);
  if (display.live && display.lastPollAt !== null && now >= display.lastPollAt + DISPLAY_STALE_MS) {
    return now < display.lastPollAt + DISPLAY_STALE_MS + DISPLAY_STOP_MS;
  }
  if (settled(shown.up, display.target.up) && settled(shown.down, display.target.down)) return false;
  if (!display.live) return now < display.startedAt + DISPLAY_STOP_MS;
  const lastPollAt = display.lastPollAt ?? display.startedAt;
  return now < lastPollAt + DISPLAY_STALE_MS + DISPLAY_STOP_MS || !settled(shown.up, display.target.up) || !settled(shown.down, display.target.down);
}

function scheduleRateFrame(): void {
  if (rateFrame !== null || !rateFrameNeeded(Date.now())) return;
  rateFrame = requestAnimationFrame(() => {
    rateFrame = null;
    const now = Date.now();
    if (!rateFrameDue(lastRateFrameAt, now)) {
      scheduleRateFrame();
      return;
    }
    lastRateFrameAt = now;
    publishDisplayRate(now);
    scheduleRateFrame();
  });
}

function setDisplayRate(target: Rate, now: number, live: boolean): void {
  const from = displayRateAt(now);
  const stop = !live && (from.up > 0 || from.down > 0);
  display = {
    from,
    target,
    startedAt: now,
    responseMs: {
      up: stop ? DISPLAY_STOP_MS : target.up >= from.up ? DISPLAY_RISE_MS : DISPLAY_FALL_MS,
      down: stop ? DISPLAY_STOP_MS : target.down >= from.down ? DISPLAY_RISE_MS : DISPLAY_FALL_MS,
    },
    stop,
    lastPollAt: now,
    live,
  };
  publishDisplayRate(now);
  scheduleRateFrame();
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
    setDisplayRate({ up: 0, down: 0 }, now, live);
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
    if (!live && sessionSeen) {
      // Stopped: the last session's waveform stays as it was until the next one.
      setDisplayRate({ up: 0, down: 0 }, now, false);
    } else {
      entries.push({ at: now, up: du / dt, down: dd / dt, dt });
      const oldest = now - SERIES_WINDOW_MS;
      let drop = 0;
      while (drop < entries.length && (entries[drop].at < oldest || entries.length - drop > SERIES_MAX)) drop += 1;
      if (drop > 0) entries = entries.slice(drop);
      pointsSignal.set(entries.map((e) => ({ at: e.at, up: e.up, down: e.down })));
      peakSignal.set(entries.reduce((m, e) => (e.down > m ? e.down : m), 0));
      const target = live ? stableTarget() : { up: 0, down: 0 };
      setDisplayRate(target, now, live);
    }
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
