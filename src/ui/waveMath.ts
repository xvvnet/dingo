// The waveform's arithmetic, apart from its views so tests can read it directly: bucketing, byte totals, the
// geometry of the drawn lines, and the two readings a cursor needs (a rate at an instant, a height on the curve).
// Time is UTC epoch milliseconds; `x` is in points from the left edge of the chart.

import type { Point } from "../telemetry";

/** At most this many points are drawn: longer spans are averaged into buckets. */
export const MAX_POINTS = 240;

/** The window of time on screen and the points to draw in it. */
export interface Domain {
  from: number;
  to: number;
  points: Point[];
}

/** Averages `points` into at most `MAX_POINTS` buckets of equal time. */
export function thin(points: Point[], from: number, to: number): Point[] {
  if (points.length <= MAX_POINTS) return points;
  const span = Math.max(1, to - from);
  const out: Point[] = [];
  let bucket = -1;
  let sum = { at: 0, up: 0, down: 0, n: 0 };
  const flush = () => {
    if (sum.n > 0) out.push({ at: sum.at, up: sum.up / sum.n, down: sum.down / sum.n });
  };
  for (const p of points) {
    const b = Math.min(MAX_POINTS - 1, Math.floor(((p.at - from) / span) * MAX_POINTS));
    if (b !== bucket) {
      flush();
      bucket = b;
      sum = { at: p.at, up: 0, down: 0, n: 0 };
    }
    sum.at = p.at;
    sum.up += p.up;
    sum.down += p.down;
    sum.n += 1;
  }
  flush();
  return out;
}

/** Bytes moved between `a` and `b` (ms), from the rates: each point's rate over the interval that ended at it. */
export function bytesBetween(points: Point[], a: number, b: number): { up: number; down: number } {
  let up = 0;
  let down = 0;
  for (let i = 1; i < points.length; i += 1) {
    const start = Math.max(a, points[i - 1].at);
    const end = Math.min(b, points[i].at);
    if (end <= start) continue;
    const seconds = (end - start) / 1000;
    up += points[i].up * seconds;
    down += points[i].down * seconds;
  }
  return { up, down };
}

/** Where `at` falls across a chart `w` points wide showing `d`. */
export const xOf = (d: { from: number; to: number }, at: number, w: number) => ((at - d.from) / Math.max(1, d.to - d.from)) * w;

/** The instant at `x` of a chart `w` points wide showing `d` (an `x` off the chart counts as its nearest edge). */
export const atOf = (d: { from: number; to: number }, x: number, w: number) => d.from + (Math.min(Math.max(x, 0), w) / Math.max(1, w)) * (d.to - d.from);

/** The rates at `at`, between the two samples around it (the first and last stand for what lies beyond them); `null` without points. */
export function valueAt(points: Point[], at: number): { up: number; down: number } | null {
  const n = points.length;
  if (n === 0) return null;
  if (n === 1 || at <= points[0].at) return { up: points[0].up, down: points[0].down };
  if (at >= points[n - 1].at) return { up: points[n - 1].up, down: points[n - 1].down };
  let lo = 0;
  let hi = n - 1;
  while (hi - lo > 1) {
    const mid = (lo + hi) >> 1;
    if (points[mid].at <= at) lo = mid;
    else hi = mid;
  }
  const a = points[lo];
  const b = points[hi];
  const f = b.at > a.at ? (at - a.at) / (b.at - a.at) : 0;
  return { up: a.up + (b.up - a.up) * f, down: a.down + (b.down - a.down) * f };
}

/** The index of the point nearest `at` in time, or -1 without points. */
export function nearestAt(points: Point[], at: number): number {
  let best = -1;
  let bestDt = Infinity;
  for (let i = 0; i < points.length; i += 1) {
    const dt = Math.abs(points[i].at - at);
    if (dt < bestDt) {
      bestDt = dt;
      best = i;
    }
  }
  return best;
}

/**
 * Where an arrow key goes from the moment read at `at` (the newest sample when nothing is read): the index it leaves
 * and the one it reaches `by` samples on, kept to the samples inside the window (the one before it, which only lets
 * the line enter from the edge, is not one to read). `null` without any.
 */
export function stepFrom(points: Point[], from: number, at: number | null, by: number): { current: number; next: number } | null {
  if (points.length === 0) return null;
  let lo = points.findIndex((p) => p.at >= from);
  if (lo < 0) lo = 0;
  const current = at === null ? points.length - 1 : nearestAt(points, at);
  return { current, next: Math.min(points.length - 1, Math.max(lo, current + by)) };
}

/** The context's path methods `trace` needs. */
export interface PathLike {
  moveTo(x: number, y: number): void;
  lineTo(x: number, y: number): void;
  quadraticCurveTo(a: number, b: number, c: number, d: number): void;
}

/** A smooth path through `pts` (midpoint quadratics, as the design draws it). */
export function trace(cx: PathLike, pts: [number, number][], move: boolean) {
  if (pts.length === 0) return;
  if (move) cx.moveTo(pts[0][0], pts[0][1]);
  else cx.lineTo(pts[0][0], pts[0][1]);
  for (let i = 1; i < pts.length - 1; i += 1) {
    cx.quadraticCurveTo(pts[i][0], pts[i][1], (pts[i][0] + pts[i + 1][0]) / 2, (pts[i][1] + pts[i + 1][1]) / 2);
  }
  if (pts.length > 1) cx.lineTo(pts[pts.length - 1][0], pts[pts.length - 1][1]);
}

/**
 * The height of the line `trace` draws through `pts` (sorted by x) at `x`: where a marker sits so it is on the line
 * and not beside it (the quadratics pass through the midpoints between the points, not through the points).
 * Beyond the first and last point it is theirs.
 */
export function curveY(pts: [number, number][], x: number): number {
  const n = pts.length;
  if (n === 0) return NaN;
  if (n === 1 || x <= pts[0][0]) return pts[0][1];
  if (x >= pts[n - 1][0]) return pts[n - 1][1];
  // The path is: pts[0], then a quadratic per interior point from the previous midpoint to the next, then a line to the end.
  let sx = pts[0][0];
  let sy = pts[0][1];
  for (let i = 1; i < n - 1; i += 1) {
    const ex = (pts[i][0] + pts[i + 1][0]) / 2;
    const ey = (pts[i][1] + pts[i + 1][1]) / 2;
    if (x <= ex) return quadY(sx, sy, pts[i][0], pts[i][1], ex, ey, x);
    sx = ex;
    sy = ey;
  }
  const ex = pts[n - 1][0];
  const ey = pts[n - 1][1];
  return ex > sx ? sy + ((ey - sy) * (x - sx)) / (ex - sx) : ey;
}

/** `y` at `x` along the quadratic from (sx, sy) through control (cx, cy) to (ex, ey), whose x never goes back. */
function quadY(sx: number, sy: number, cx: number, cy: number, ex: number, ey: number, x: number): number {
  if (x <= sx) return sy;
  if (x >= ex) return ey;
  let lo = 0;
  let hi = 1;
  for (let i = 0; i < 24; i += 1) {
    const t = (lo + hi) / 2;
    const u = 1 - t;
    if (u * u * sx + 2 * u * t * cx + t * t * ex < x) lo = t;
    else hi = t;
  }
  const t = (lo + hi) / 2;
  const u = 1 - t;
  return u * u * sy + 2 * u * t * cy + t * t * ey;
}

/** The chart's vertical bands for a canvas `h` tall: the top of the download, the bottom of the upload and the baseline between. */
export function bands(h: number): { top: number; bottom: number; base: number } {
  const top = 12;
  const bottom = h - 20;
  return { top, bottom, base: Math.round(top + (bottom - top) * 0.66) };
}

/** The download and upload lines of `d`, as points of a canvas `w` by `h`, scaled by `sc` (rates at the full height). */
export function lines(d: Domain, sc: { down: number; up: number }, w: number, h: number): { pd: [number, number][]; pu: [number, number][] } {
  const { top, bottom, base } = bands(h);
  const pd: [number, number][] = d.points.map((p) => [xOf(d, p.at, w), base - (Math.min(p.down, sc.down) / sc.down) * (base - top)]);
  const pu: [number, number][] = d.points.map((p) => [xOf(d, p.at, w), base + (Math.min(p.up, sc.up) / sc.up) * (bottom - base)]);
  // One point alone is a flat line from the left edge.
  if (pd.length === 1) {
    pd.unshift([0, pd[0][1]]);
    pu.unshift([0, pu[0][1]]);
  }
  return { pd, pu };
}
