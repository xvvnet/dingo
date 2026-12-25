// The live rate waveform: download rises in ember above the baseline, upload falls in cold blue below it.
// Hover (or the arrow keys) reads one moment; dragging (or Shift + arrows) selects a span and totals it.
//
// A finger reads it too, and follows the finger as it moves: touch events (not the pan, which says nothing until it
// ends) drive the line, the numbers and the span together, all read from the data the chart is drawn from.
//   - A finger that goes sideways takes the touch from the page's scrolling and scrubs: the span from where it came
//     down to where it is, the moment under it read out. One that goes up or down is left to the page.
//   - A finger that rests on the chart for a moment reads the moment under it; moving on from there scrubs.
//   - A tap reads one moment and keeps it; tapping that moment again puts it away.
//   - Lifting keeps a scrubbed span (its totals stay, with the button that clears it) and puts away the line; the
//     system taking the touch away (a back swipe, a call) puts everything back as it was.
// The page's scrolling and the chart share a finger by one rule, decided twice: natively on a phone (`panActivation`: the
// pan wakes only past a sideways offset and fails past a vertical one, so the page keeps a vertical drag with no round
// trip through JS) and in the touches themselves (`sideways`, read from the finger's own moves and by the responder
// handlers below), for the finger the platform's pan was not given, and where there is no such pan to set.
// The keys: Left and Right read one sample at a time, Page Up and Page Down ten, Home the oldest and End the newest; Shift
// extends the span; Escape puts it all away. A screen reader's increment and decrement step the same way (the chart is an
// `adjustable` element whose value is the moment read).
// While a finger or the mouse drags, the window of time is held still, so the chart does not slide under it.
// The chart is three canvases so that a drag redraws only the small ones: the selection behind (and the light that flows
// along the baseline while the tunnel comes up, `connectingLight.ts`), the lines in the middle (drawn when the data or the
// window change), and the live head and the reading in front.

import { batch, Canvas, computed, effect, platform, signal, Text, untracked, View, type ViewRef } from "nsh";
import { ContentButton } from "./controls/Button";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { formatBytes } from "../format";
import { series } from "../telemetry";
import { tunnel } from "./connection";
import { drawLight, FALLOFF, useConnectingLight } from "./connectingLight";
import { formatAgo, formatRate, formatSpan } from "./format";
import { reduced, useTicker } from "./motion";
import { COLD, EMBER, fixed, FONT_SIZE, RADIUS, SERIES, touchSlop } from "./tokens";
import { Icon, Lucide } from "./icons/Icon";
import { tint } from "./heat";
import { atOf, bands, bytesBetween, curveY, type Domain, lines, stepFrom, thin, trace, valueAt, xOf } from "./waveMath";

export type Range = "1m" | "5m" | "session";

/**
 * What the chart is drawn in: for dark glass (the desktop and the phone in the dark) or for a light ground (the
 * desktop's frosted white and the phone's white card in the light). Every color of the chart and of the reading and
 * selection chips over it is here, so an appearance is one table and a canvas never takes a color from the page it sits
 * on by accident.
 */
export interface Ink {
  grid: string;
  baseline: string;
  scale: string;
  axis: string;
  selection: string;
  selectionEdge: string;
  downFill: [string, string, string];
  downLine: [string, string, string];
  downGlow: string;
  upFill: string;
  upLine: string;
  /** The light on the baseline while connecting: its glow from the middle out (`FALLOFF`), and the bright line through it. */
  connecting: string[];
  connectingLine: string;
  connectingLineClear: string;
  /** The live head's halo: its color, drawn at a strength that breathes. */
  halo: string;
  head: string;
  cursor: string;
  curveEdge: string;
  down: string;
  up: string;
  /** The end of the fill that fades to nothing, in its own hue (a gradient to clear black would pass through grey). */
  upClear: string;
  /** The chips over the chart: the reading's numbers and the selected span's. */
  chip: { fill: string; line: string; muted: string; down: string; up: string; ink: string; close: string; closeInk: string };
}

/**
 * The ember's amber end on a white card, where `EMBER.light` would be too pale to read as a line (2.3:1). The only
 * colors of the chart without a token: the theme has no stop between its ember and a deep amber.
 */
const AMBER_ON_LIGHT = ["#F07A22", "#E39A18"] as const;
/** The download figure in the reading chip on a light sheet: `SERIES.down.light` darkened to 4.8:1 on the chip (white card under the sheet) for 11-point text. */
const DOWN_TEXT_ON_LIGHT = "#C73F0B";

/**
 * The chart's ink on dark glass (`light` false) or on a light card (`light` true), from the theme's tokens: the glass
 * family for the lines and axis text, the paper family for the chips floating over it, the ember stops and the data
 * colors of that appearance for the series. Which table is read follows `light` (the ground the chart sits on): both
 * surfaces pass the system's appearance, so the chart, its axis and the chips over it turn with the glass. Each accessor
 * is a reactive read, so a canvas that calls `ink()` draws again when the ground (or the theme) changes.
 */
export function inkFor(light: boolean): Ink {
  const k = light ? "light" : "dark";
  const glass = (light ? fixed.glassLight : fixed.glassDark)();
  const sheet = (light ? fixed.paperLight : fixed.paperDark)();
  const down = SERIES.down[k];
  const up = SERIES.up[k];
  const { deep, mid, light: pale } = EMBER;
  return {
    grid: tint(glass.ink, light ? 0.08 : 0.055),
    baseline: tint(glass.ink, light ? 0.2 : 0.12),
    scale: glass.muted,
    axis: glass.muted,
    selection: tint(light ? down : mid, light ? 0.09 : 0.13),
    selectionEdge: tint(light ? down : pale, light ? 0.5 : 0.55),
    downFill: light ? [tint(deep, 0.38), tint(deep, 0.11), tint(deep, 0)] : [tint(mid, 0.55), tint(deep, 0.16), tint(deep, 0)],
    downLine: light ? [deep, AMBER_ON_LIGHT[0], AMBER_ON_LIGHT[1]] : [deep, mid, pale],
    downGlow: tint(deep, light ? 0.32 : 0.65),
    upFill: tint(up, light ? 0.2 : 0.3),
    upLine: tint(up, 0.85),
    connecting: FALLOFF.map((f) => tint(mid, (light ? 0.4 : 0.5) * f)),
    connectingLine: tint(light ? down : pale, light ? 0.85 : 0.95),
    connectingLineClear: tint(light ? down : pale, 0),
    halo: light ? down : mid,
    head: light ? down : pale,
    cursor: tint(glass.ink, light ? 0.3 : 0.28),
    curveEdge: tint(sheet.surface, 0.95),
    down: light ? down : pale,
    up: light ? up : COLD,
    upClear: tint(up, 0),
    chip: {
      fill: sheet.surface,
      line: sheet.line,
      muted: sheet.muted,
      down: light ? DOWN_TEXT_ON_LIGHT : pale,
      up: light ? up : COLD,
      ink: sheet.ink,
      close: tint(sheet.ink, light ? 0.12 : 0.15),
      closeInk: sheet.ink,
    },
  };
}

/**
 * The ranges of the picker. `label` is read where it is shown, so it follows the app's language: pass this array itself
 * as the picker's options (a segmented control keeps a segment while its option object is the same one, so a copy made on
 * each render would mount every segment again when the language changes).
 */
export const RANGES: readonly { id: Range; label: string; ms: number }[] = [
  {
    id: "1m",
    get label() {
      return t("wave.range1m");
    },
    ms: 60_000,
  },
  {
    id: "5m",
    get label() {
      return t("wave.range5m");
    },
    ms: 300_000,
  },
  {
    id: "session",
    get label() {
      return t("wave.rangeSession");
    },
    ms: 0,
  },
];

/** How long a finger rests before it reads the moment under it, and how far it moves before that is a drag (points). */
const HOLD_MS = 120;
const SLOP = 4;
/** A touch that moves more than this is not a tap. */
const TAP_SLOP = 10;
/** The reading's guessed width, until it has been laid out (points). */
const TIP_WIDTH = 190;
/**
 * How far a pan must go sideways before the chart takes it from the page, and how far up or down first leaves it to
 * the page (points): the platform's own rule (`panActivation`), decided natively as the finger moves. The sideways
 * offset is above a finger's own wobble on a vertical scroll; the vertical one is a deliberate scroll's first move.
 */
const PAN_ACTIVE_X = 6;
const PAN_FAIL_Y = 10;

/** The clear button's face (points); a finger's reach beyond it is `touchSlop`'s, a pointer's a few points. */
const CLEAR_SIZE = 18;
const CLEAR_SLOP_POINTER = 3;

/** Whether a finger that has moved `dx` across and `dy` down since it landed has gone sideways: the chart's, not the page's. */
export function sideways(dx: number, dy: number): boolean {
  return Math.abs(dx) >= SLOP && Math.abs(dx) > Math.abs(dy);
}

/** What a key does to the reading: step it by samples, or go to an end of the window; `extend` grows the span with it. */
export type KeyCommand = { kind: "step"; by: number; extend: boolean } | { kind: "clear" };

/** The command a key (with or without Shift) is, or `null` for a key the chart leaves alone. */
export function keyCommand(key: string, shift: boolean): KeyCommand | null {
  switch (key) {
    case "ArrowLeft":
      return { kind: "step", by: -1, extend: shift };
    case "ArrowRight":
      return { kind: "step", by: 1, extend: shift };
    case "PageUp":
      return { kind: "step", by: -10, extend: shift };
    case "PageDown":
      return { kind: "step", by: 10, extend: shift };
    case "Home":
      return { kind: "step", by: Number.NEGATIVE_INFINITY, extend: shift };
    case "End":
      return { kind: "step", by: Number.POSITIVE_INFINITY, extend: shift };
    case "Escape":
      return { kind: "clear" };
    default:
      return null;
  }
}

/**
 * What a step does: the moment it reads and, when it `extend`s, the span from the moment read (or the newest, with
 * nothing read) to the one reached. `null` without any samples. `by` of plus or minus infinity goes to an end of the
 * window.
 */
export function stepReading(
  points: Domain["points"],
  from: number,
  at: number | null,
  selection: { a: number; b: number } | null,
  by: number,
  extend: boolean,
): { at: number; span: { a: number; b: number } | null } | null {
  const s = stepFrom(points, from, at, by);
  if (!s) return null;
  const reached = points[s.next].at;
  return { at: reached, span: extend ? { a: selection ? selection.a : points[s.current].at, b: reached } : null };
}

/** The keys the chart takes while it has the focus, so the page does not scroll under them (Escape is left to go back). */
const CAPTURED_KEYS = ["ArrowLeft", "ArrowRight", "PageUp", "PageDown", "Home", "End"].flatMap((k) => [k, `shift+${k}`]);

type Selection = { range: Range; a: number; b: number } | null;
/** Where the reading is: a fraction of the chart's width (it follows a pointer over a moving chart), or an instant (it stays on the data). */
type CursorState = { range: Range; f?: number; at?: number } | null;

/** One drag of a span, by the mouse or by a finger, in the window of time it began in. */
interface Drag {
  d: Domain;
  /** Where it began (points from the chart's left edge) and the instant there. */
  ax: number;
  a: number;
  touch: boolean;
  prior: { selection: Selection; cursor: CursorState };
}

/** A finger on the chart: resting until it scrubs (`hold` has read the moment under it, `scrub` is dragging a span). */
interface Finger {
  id: number;
  x0: number;
  y0: number;
  x: number;
  y: number;
  /** The window of time at the moment it came down: what its first touch means. */
  d0: Domain;
  mode: "pending" | "hold" | "scrub";
  timer: ReturnType<typeof setTimeout> | null;
  prior: { selection: Selection; cursor: CursorState };
}

export function Wave(props: { range: () => Range; now: () => number; /** Drawn for a light ground (default: the dark glass); a page passes the system's appearance. */ light?: () => boolean }) {
  const light = () => props.light?.() === true;
  const ink = computed(() => inkFor(light()));
  const width = signal(0);
  /** Ticks while the live head is on screen, to pulse its halo; it stops (and the halo rests) when the system asks for less motion, and starts again when it no longer does. Only the front canvas reads it. */
  const pulse = useTicker(() => tunnel.on() && props.range() !== "session", 66);
  /** The light along the baseline while the tunnel comes up; only the back canvas reads it. */
  const glow = useConnectingLight(() => tunnel.connecting());
  /** The moment being read (a pointer's, a finger's, the keyboard's), scoped to its range. */
  const cursorAt = signal<CursorState>(null);
  const cursor = computed(() => {
    const c = cursorAt();
    return c && c.range === props.range() ? c : null;
  });
  /** The selected span in epoch ms (anchor first), while dragging and after. */
  const selected = signal<Selection>(null);
  /** A new range starts clean: a span or a moment picked in another range is not shown. */
  const selection = Object.assign(
    computed(() => {
      const v = selected();
      return v && v.range === props.range() ? { a: v.a, b: v.b } : null;
    }),
    { set: (v: { a: number; b: number } | null) => selected.set(v && { range: untracked(props.range), ...v }) },
  );
  /** The window of time held still while a drag is on, so the chart does not slide under the finger. */
  const frozen = signal<{ range: Range; d: Domain } | null>(null);
  let drag: Drag | null = null;
  let finger: Finger | null = null;
  /** Where the mouse went down, in the chart (the pan reports it in the window); and the chart's left edge in the window. */
  let pressX: number | null = null;
  let pageX = 0;
  /** A press that comes right after a drag ended is that drag lifting, not a tap. */
  let ignorePressUntil = 0;
  let node: ViewRef | undefined;
  effect(() => () => {
    if (finger?.timer) clearTimeout(finger.timer);
  });

  const domain = computed<Domain>(() => {
    const all = series();
    const now = Math.max(props.now(), all.length ? all[all.length - 1].at : 0);
    const r = RANGES.find((x) => x.id === props.range())!;
    let from: number;
    if (r.ms > 0) from = now - r.ms;
    else {
      const since = snapshot().connectedAt;
      from = since ?? (all.length ? all[0].at : now - 60_000);
      if (all.length && all[0].at > from) from = Math.min(from, all[0].at);
      if (now - from < 10_000) from = now - 10_000;
    }
    // Keep one point before the window so the line enters from the left edge.
    let first = all.findIndex((p) => p.at >= from);
    if (first < 0) first = all.length;
    const visible = all.slice(Math.max(0, first - 1));
    return { from, to: now, points: thin(visible, from, now) };
  });
  /** What is drawn and read: the live window, or the one held still by a drag. */
  const view = computed<Domain>(() => {
    const f = frozen();
    return f && f.range === props.range() ? f.d : domain();
  });

  const setCursorF = (f: number | null) => cursorAt.set(f === null ? null : { range: untracked(props.range), f: Math.min(1, Math.max(0, f)) });
  const setCursorX = (x: number) => {
    const w = untracked(width);
    setCursorF(w > 0 ? x / w : null);
  };

  const scales = computed(() => {
    const d = view();
    let md = 0;
    let mu = 0;
    for (const p of d.points) {
      if (p.at < d.from) continue;
      if (p.down > md) md = p.down;
      if (p.up > mu) mu = p.up;
    }
    return { down: Math.max(md * 1.15, 256 * 1024), up: Math.max(mu * 1.2, 40 * 1024), seen: md > 0 || mu > 0 };
  });

  /** The lines of the current window, worked out once for the canvases that draw them and the reading that sits on them. */
  let geo: { d: Domain; sc: ReturnType<typeof scales>; w: number; h: number; value: ReturnType<typeof lines> } | null = null;
  const geometry = (d: Domain, sc: ReturnType<typeof scales>, w: number, h: number) => {
    if (geo && geo.d === d && geo.sc === sc && geo.w === w && geo.h === h) return geo.value;
    const value = lines(d, sc, w, h);
    geo = { d, sc, w, h, value };
    return value;
  };

  /** The moment under the cursor: where it is on the chart (held within the data), its instant, and the rates then. */
  const reading = computed(() => {
    const c = cursor();
    const d = view();
    const w = width();
    if (c === null || w <= 0 || d.points.length === 0) return null;
    let x = c.f !== undefined ? c.f * w : xOf(d, c.at ?? d.to, w);
    if (x < 0 || x > w) return null;
    const first = Math.max(0, xOf(d, d.points[0].at, w));
    const last = Math.min(w, xOf(d, d.points[d.points.length - 1].at, w));
    if (last >= first) x = Math.min(Math.max(x, first), last);
    const at = atOf(d, x, w);
    const v = valueAt(d.points, at)!;
    return { x, at, down: v.down, up: v.up, d };
  });

  const summary = computed(() => {
    const s = selection();
    if (!s) return null;
    const a = Math.min(s.a, s.b);
    const b = Math.max(s.a, s.b);
    if (b - a < 1000) return null;
    const bytes = bytesBetween(series(), a, b);
    return { span: b - a, ...bytes };
  });

  const axis = computed(() => {
    const r = props.range();
    const now = t("fmt.now");
    if (r === "1m") return [t("wave.axis1mStart"), t("wave.axis1mMid"), now];
    if (r === "5m") return [t("wave.axis5mStart"), t("wave.axis5mMid"), now];
    const d = view();
    return [t("wave.axisSpanAgo", { span: formatSpan(d.to - d.from) }), "", now];
  });

  const label = computed(() => {
    const d = domain();
    let peakDown = 0;
    let peakUp = 0;
    for (const p of d.points) {
      peakDown = Math.max(peakDown, p.down);
      peakUp = Math.max(peakUp, p.up);
    }
    const r = RANGES.find((x) => x.id === props.range())!;
    return t("wave.label", { range: r.label, down: formatRate(peakDown), up: formatRate(peakUp) });
  });

  type Cx = Parameters<Parameters<typeof Canvas>[0]["draw"]>[0];

  /** Behind the lines: the light of a connection coming up, and the selected span. A drag redraws only this and the reading in front. */
  const drawSelection = (cx: Cx, size: { width: number; height: number }) => {
    const w = size.width;
    const h = size.height;
    cx.clearRect(0, 0, w, h);
    drawLight(cx, glow(), w, h, ink());
    const s = selection();
    if (!s) return;
    const d = view();
    const { top, bottom } = bands(h);
    const x1 = Math.max(0, xOf(d, Math.min(s.a, s.b), w));
    const x2 = Math.min(w, xOf(d, Math.max(s.a, s.b), w));
    if (x2 > x1) {
      const k = ink();
      cx.fillStyle = k.selection;
      cx.fillRect(x1, top - 6, x2 - x1, bottom - top + 6);
      cx.fillStyle = k.selectionEdge;
      cx.fillRect(x1, top - 6, 1, bottom - top + 6);
      cx.fillRect(x2 - 1, top - 6, 1, bottom - top + 6);
    }
  };

  /** The chart itself: grid, axis, the lines and their fills. It reads nothing a drag changes. */
  const drawChart = (cx: Cx, size: { width: number; height: number }) => {
    const w = size.width;
    const h = size.height;
    const d = view();
    const sc = scales();
    const on = tunnel.on();
    const { top, bottom, base } = bands(h);
    const k = ink();
    cx.clearRect(0, 0, w, h);

    // Grid: two faint dashed lines above the baseline, one scale label.
    cx.strokeStyle = k.grid;
    cx.lineWidth = 1;
    cx.setLineDash([2, 5]);
    for (const f of [0.33, 0.66]) {
      const y = Math.round(top + (base - top) * f) + 0.5;
      cx.beginPath();
      cx.moveTo(0, y);
      cx.lineTo(w, y);
      cx.stroke();
    }
    cx.setLineDash([]);
    cx.strokeStyle = k.baseline;
    cx.beginPath();
    cx.moveTo(0, base + 0.5);
    cx.lineTo(w, base + 0.5);
    cx.stroke();
    cx.font = `${FONT_SIZE.axis}px ui-monospace, Menlo, monospace`;
    cx.fontVariantNumeric = "tabular-nums";
    cx.fillStyle = k.scale;
    cx.textAlign = "right";
    // The scale label only means something once a positive rate has been drawn.
    if (sc.seen) cx.fillText(formatRate(sc.down * 0.67), w - 18, top + (base - top) * 0.33 - 4);

    // Time axis.
    const ax = axis();
    cx.fillStyle = k.axis;
    cx.textBaseline = "bottom";
    cx.textAlign = "left";
    cx.fillText(ax[0], 18, h - 2);
    cx.textAlign = "center";
    if (ax[1]) cx.fillText(ax[1], w / 2, h - 2);
    cx.textAlign = "right";
    cx.fillText(ax[2], w - 18, h - 2);
    cx.textBaseline = "alphabetic";

    const { pd, pu } = geometry(d, sc, w, h);
    if (pd.length > 1) {
      cx.globalAlpha = on ? 1 : tunnel.state() === "disconnecting" ? 0.7 : 0.35;
      // Download: ember area and a glowing ember line.
      const fill = cx.createLinearGradient(0, top, 0, base);
      fill.addColorStop(0, k.downFill[0]);
      fill.addColorStop(0.6, k.downFill[1]);
      fill.addColorStop(1, k.downFill[2]);
      cx.beginPath();
      cx.moveTo(pd[0][0], base);
      trace(cx, pd, false);
      cx.lineTo(pd[pd.length - 1][0], base);
      cx.closePath();
      cx.fillStyle = fill;
      cx.fill();
      const line = cx.createLinearGradient(0, 0, w, 0);
      line.addColorStop(0, k.downLine[0]);
      line.addColorStop(0.6, k.downLine[1]);
      line.addColorStop(1, k.downLine[2]);
      cx.save();
      cx.shadowColor = k.downGlow;
      cx.shadowBlur = on ? 12 : 0;
      cx.beginPath();
      trace(cx, pd, true);
      cx.strokeStyle = line;
      cx.lineWidth = 2;
      cx.lineJoin = "round";
      cx.stroke();
      cx.restore();

      // Upload: cold blue, mirrored below.
      const ufill = cx.createLinearGradient(0, base, 0, bottom);
      ufill.addColorStop(0, k.upClear);
      ufill.addColorStop(1, k.upFill);
      cx.beginPath();
      cx.moveTo(pu[0][0], base);
      trace(cx, pu, false);
      cx.lineTo(pu[pu.length - 1][0], base);
      cx.closePath();
      cx.fillStyle = ufill;
      cx.fill();
      cx.beginPath();
      trace(cx, pu, true);
      cx.strokeStyle = k.upLine;
      cx.lineWidth = 1.25;
      cx.stroke();
      cx.globalAlpha = 1;
    }

    // Fade in from the left edge, as the design's mask does.
    cx.save();
    cx.globalCompositeOperation = "destination-out";
    const fade = cx.createLinearGradient(0, 0, w * 0.14, 0);
    fade.addColorStop(0, "rgba(0,0,0,1)");
    fade.addColorStop(1, "rgba(0,0,0,0)");
    cx.fillStyle = fade;
    cx.fillRect(0, 0, w * 0.14, bottom);
    cx.restore();
  };

  /** In front: the live head and the moment being read, a few shapes, redrawn as often as the finger moves. */
  const drawReading = (cx: Cx, size: { width: number; height: number }) => {
    const w = size.width;
    const h = size.height;
    cx.clearRect(0, 0, w, h);
    const d = view();
    const { bottom } = bands(h);
    const { pd, pu } = geometry(d, scales(), w, h);
    if (pd.length < 2) return;

    // The live head, its halo pulsing slowly (1.6 s cycle); still when the system asks for reduced motion.
    if (tunnel.on() && props.range() !== "session") {
      const head = pd[pd.length - 1];
      const k = reduced() ? 0 : (1 - Math.cos(((pulse() % 1600) / 1600) * Math.PI * 2)) / 2;
      cx.beginPath();
      cx.arc(head[0] - 1, head[1], 7 + 4 * k, 0, Math.PI * 2);
      cx.fillStyle = tint(ink().halo, Number((0.18 - 0.1 * k).toFixed(3)));
      cx.fill();
      cx.beginPath();
      cx.arc(head[0] - 1, head[1], 3, 0, Math.PI * 2);
      cx.fillStyle = ink().head;
      cx.fill();
    }

    // The moment being read: a line at the cursor and a dot on each curve exactly there.
    const r = reading();
    if (r) {
      const k = ink();
      cx.strokeStyle = k.cursor;
      cx.lineWidth = 1;
      cx.beginPath();
      cx.moveTo(r.x, 4);
      cx.lineTo(r.x, bottom);
      cx.stroke();
      for (const [curve, color] of [
        [pd, k.down],
        [pu, k.up],
      ] as const) {
        cx.beginPath();
        cx.arc(r.x, curveY(curve, r.x), 3.5, 0, Math.PI * 2);
        cx.fillStyle = color;
        cx.fill();
        cx.lineWidth = 2;
        cx.strokeStyle = k.curveEdge;
        cx.stroke();
      }
    }
  };

  // --- Dragging a span: the mouse's pan, or a finger's scrub. ---

  const capture = () => ({ selection: untracked(selected), cursor: untracked(cursorAt) });

  /** Starts a span at `ax`, held in the window `d` it was started in, with the other end at `x`. */
  const beginDrag = (d: Domain, ax: number, x: number, touch: boolean, prior: Drag["prior"]) => {
    const w = untracked(width);
    const a = atOf(d, ax, w);
    drag = { d, ax, a, touch, prior };
    batch(() => {
      frozen.set({ range: untracked(props.range), d });
      selection.set({ a, b: atOf(d, x, w) });
      setCursorX(x);
    });
  };

  const moveDrag = (x: number) => {
    if (!drag) return;
    const dg = drag;
    batch(() => {
      selection.set({ a: dg.a, b: atOf(dg.d, x, untracked(width)) });
      setCursorX(x);
    });
  };

  /** Ends the drag at `x`: a span of any length is kept (a finger puts the line away), one under a few points clears; cancelled, it all goes back. */
  const endDrag = (x: number, cancelled: boolean) => {
    const dg = drag;
    if (!dg) return;
    drag = null;
    batch(() => {
      if (cancelled) {
        selected.set(dg.prior.selection);
        cursorAt.set(dg.prior.cursor);
      } else {
        if (Math.abs(x - dg.ax) < SLOP) selection.set(null);
        else selection.set({ a: dg.a, b: atOf(dg.d, x, untracked(width)) });
        if (dg.touch) cursorAt.set(null);
        else setCursorX(x);
      }
      frozen.set(null);
    });
    if (!cancelled && dg.touch) ignorePressUntil = Date.now() + 400;
  };

  // --- A finger. ---

  const stopTimer = (f: Finger) => {
    if (f.timer !== null) clearTimeout(f.timer);
    f.timer = null;
  };

  /** The finger has rested: read the moment under it, with the window held still. */
  const rest = () => {
    const f = finger;
    if (!f || f.mode !== "pending") return;
    f.timer = null;
    f.mode = "hold";
    batch(() => {
      frozen.set({ range: untracked(props.range), d: f.d0 });
      setCursorX(f.x);
    });
  };

  /** The finger scrubs: the span runs from where it came down to where it is. */
  const scrub = () => {
    const f = finger;
    if (!f || f.mode === "scrub") return;
    stopTimer(f);
    f.mode = "scrub";
    beginDrag(f.d0, f.x0, f.x, true, f.prior);
  };

  /** The finger is gone (`cancelled`: taken away by the system, or the chart changed size under it). */
  const lift = (cancelled: boolean) => {
    const f = finger;
    if (!f) return;
    finger = null;
    stopTimer(f);
    if (f.mode === "scrub") {
      endDrag(f.x, cancelled);
      return;
    }
    if (f.mode === "hold") {
      // A held reading stays where it was read, on the data; cancelled, it goes.
      batch(() => {
        const r = cancelled ? null : untracked(reading);
        if (r) cursorAt.set({ range: untracked(props.range), at: r.at });
        else cursorAt.set(f.prior.cursor);
        frozen.set(null);
      });
      return;
    }
    if (cancelled || Math.hypot(f.x - f.x0, f.y - f.y0) > TAP_SLOP) return;
    // A tap reads the moment it touched and keeps it; a tap on a kept moment puts it away.
    const w = untracked(width);
    const r = untracked(reading);
    const c = untracked(cursor);
    if (r && c && c.at !== undefined && Math.abs(r.x - f.x0) < 16) cursorAt.set(null);
    else if (w > 0) cursorAt.set({ range: untracked(props.range), at: atOf(f.d0, f.x0, w) });
  };

  const cancelAll = () => {
    lift(true);
    if (drag) endDrag(drag.ax, true);
  };

  // --- The keyboard. ---

  /** What a screen reader hears as the chart's value: the moment being read, as the reading beside the line says it. */
  const valueText = computed(() => {
    const r = reading();
    return r ? `${formatAgo(r.d.to - r.at)}, ↓ ${formatRate(r.down)}, ↑ ${formatRate(r.up)}` : undefined;
  });

  const step = (by: number, extend: boolean) => {
    const d = untracked(view);
    const r = untracked(reading);
    const next = stepReading(d.points, d.from, r ? r.at : null, untracked(selection), by, extend);
    if (!next) return;
    batch(() => {
      if (next.span) selection.set(next.span);
      cursorAt.set({ range: untracked(props.range), at: next.at });
    });
  };

  return (
    <View class="flex-1 min-h-[132px] relative">
      <View
        testID="rate-wave"
        class="flex-1 relative rounded-lg focus-visible:ring-2 focus-visible:ring-ring"
        focusable
        role="adjustable"
        accessibilityLabel={label()}
        accessibilityValue={valueText() === undefined ? undefined : { text: valueText() }}
        accessibilityActions={[{ name: "increment" }, { name: "decrement" }]}
        onAccessibilityAction={(e) => {
          if (e.actionName === "increment") step(1, false);
          else if (e.actionName === "decrement") step(-1, false);
        }}
        captureKeys={CAPTURED_KEYS}
        panActivation={platform.os === "ios" || platform.os === "android" ? { activeOffsetX: PAN_ACTIVE_X, failOffsetY: PAN_FAIL_Y } : undefined}
        accessibilityHint={platform.os === "ios" || platform.os === "android" ? t("wave.touchHint") : t("wave.hint")}
        ref={(r: ViewRef) => (node = r)}
        onLayout={(e) => {
          const w = e.bounds.size.width;
          // A chart that changes size under a drag would put the finger on another moment: let that drag go.
          if (w !== untracked(width)) cancelAll();
          width.set(w);
          void node?.measure().then((m) => {
            if (m) pageX = m.pagePosition.x;
          });
        }}
        onMouseMove={(e) => {
          // A finger is no hover (Android reports one while it nears the glass), and a finger down owns the chart.
          if (e.pointerType === "touch" || finger) return;
          // A drag whose release was not heard (the button came up outside the window) ends with the next move.
          if (drag && !drag.touch && e.pressedButton === null) endDrag(e.position.x, false);
          setCursorX(e.position.x);
          if (drag && !drag.touch) moveDrag(e.position.x);
        }}
        onMouseUp={(e) => {
          if (drag && !drag.touch) endDrag(e.position.x, false);
        }}
        onMouseLeave={() => {
          if (!drag && !finger) cursorAt.set(null);
        }}
        onPressDown={(e) => {
          pressX = e.position.x;
        }}
        onPressUp={() => {
          pressX = null;
        }}
        onPanStart={(e) => {
          if (finger) {
            // The platform's pan took a finger the touch events did not: follow it all the same.
            scrub();
            return;
          }
          const x = pressX ?? e.origin.x - pageX;
          beginDrag(untracked(domain), x, x, false, capture());
        }}
        onPanEnd={(e) => {
          if (finger) {
            lift(e.cancelled);
            return;
          }
          if (drag) endDrag(drag.ax + e.translation.x, e.cancelled);
          pressX = null;
        }}
        onPress={() => {
          pressX = null;
          if (!drag && finger?.mode !== "scrub" && Date.now() >= ignorePressUntil) selection.set(null);
        }}
        onTouchStart={(e) => {
          if (e.pointerType === "mouse") return;
          if (finger) {
            // A second finger is not ours; a lone one means the last finger's end was never heard: that gesture is over.
            if (e.touches.length > 1) return;
            lift(true);
          }
          finger = {
            id: e.identifier,
            x0: e.locationX,
            y0: e.locationY,
            x: e.locationX,
            y: e.locationY,
            d0: untracked(domain),
            mode: "pending",
            timer: setTimeout(rest, HOLD_MS),
            prior: capture(),
          };
        }}
        onMoveShouldSetResponder={(e, g) => {
          if (e.pointerType === "mouse" || !finger) return false;
          // Sideways takes the touch from the page; a finger that has read a moment keeps it whichever way it goes.
          return finger.mode !== "pending" || sideways(g.dx, g.dy);
        }}
        onResponderGrant={(e) => {
          if (finger && e.pointerType !== "mouse") {
            finger.x = e.locationX;
            finger.y = e.locationY;
            scrub();
          }
          // True keeps the page's scrolling and the platform's pan from taking the touch.
          return true;
        }}
        onResponderTerminationRequest={() => false}
        onTouchMove={(e) => {
          // A mouse drag reports its moves here too; the mouse's own events and the pan stay its owners.
          if (e.pointerType === "mouse") {
            if (drag && !drag.touch) moveDrag(e.locationX);
            return;
          }
          const f = finger;
          if (!f || e.identifier !== f.id) return;
          f.x = e.locationX;
          f.y = e.locationY;
          if (f.mode === "scrub") moveDrag(f.x);
          else if (f.mode === "hold") {
            if (Math.abs(f.x - f.x0) > SLOP) {
              scrub();
              moveDrag(f.x);
            } else setCursorX(f.x);
          } else if (sideways(f.x - f.x0, f.y - f.y0)) {
            // The finger has gone sideways: it is the chart's. (The page's scroll view lets go of it by `panActivation` on a
            // phone; the responder below says the same where the platform's pan is not there to.)
            scrub();
            moveDrag(f.x);
          } else if (Math.hypot(f.x - f.x0, f.y - f.y0) > TAP_SLOP) stopTimer(f);
        }}
        onTouchEnd={(e) => {
          const f = finger;
          if (!f || e.identifier !== f.id) return;
          f.x = e.locationX;
          f.y = e.locationY;
          lift(false);
        }}
        onTouchCancel={(e) => {
          if (finger && e.identifier === finger.id) lift(true);
        }}
        onResponderTerminate={() => lift(true)}
        onKeyDown={(e) => {
          const command = keyCommand(e.key, e.modifiers.shift);
          if (!command) return;
          if (command.kind === "step") step(command.by, command.extend);
          else {
            cancelAll();
            selection.set(null);
            cursorAt.set(null);
          }
        }}
        onFocusOut={() => {
          if (!drag && !finger) cursorAt.set(null);
        }}
      >
        <Canvas class="absolute inset-0" style={{ pointerEvents: "none" }} accessibilityElementsHidden draw={drawSelection} />
        <Canvas class="absolute inset-0" style={{ pointerEvents: "none" }} accessibilityElementsHidden draw={drawChart} />
        <Canvas class="absolute inset-0" style={{ pointerEvents: "none" }} accessibilityElementsHidden draw={drawReading} />
        <If when={reading()}>{(r) => <Tip reading={r} width={width} chip={() => ink().chip} />}</If>
      </View>
      <SelectionBar summary={summary} clear={() => selection.set(null)} chip={() => ink().chip} />
    </View>
  );
}

/** The numbers of the moment being read, beside its line: on the right of it, or on the left where the right has no room. */
function Tip(props: { reading: () => { x: number; at: number; down: number; up: number; d: Domain }; width: () => number; chip: () => Ink["chip"] }) {
  const tipWidth = signal(0);
  const left = () => {
    const w = props.width();
    const tw = tipWidth() || TIP_WIDTH;
    const x = props.reading().x;
    const beside = x + 10 + tw <= w ? x + 10 : x - 10 - tw;
    return Math.max(0, Math.min(beside, w - tw));
  };
  return (
    <View
      testID="wave-tip"
      accessibilityLiveRegion="polite"
      onLayout={(e) => tipWidth.set(e.bounds.size.width)}
      class="absolute top-1 flex-row items-center gap-2 px-2.5 py-1.5 border shadow-lg"
      style={{
        left: left(),
        borderRadius: RADIUS.compact,
        pointerEvents: "none",
        backgroundColor: props.chip().fill,
        borderColor: props.chip().line,
      }}
    >
      <Text style={{ fontSize: FONT_SIZE.micro, color: props.chip().muted }}>
        {formatAgo(props.reading().d.to - props.reading().at)}
      </Text>
      <Text class="font-semibold" style={{ fontSize: FONT_SIZE.micro, color: props.chip().down, fontVariant: ["tabular-nums"] }}>
        {`↓ ${formatRate(props.reading().down)}`}
      </Text>
      <Text class="font-semibold" style={{ fontSize: FONT_SIZE.micro, color: props.chip().up, fontVariant: ["tabular-nums"] }}>
        {`↑ ${formatRate(props.reading().up)}`}
      </Text>
    </View>
  );
}

/** The selected span's length and bytes, with a button that clears it. Shown only while a span is selected. */
function SelectionBar(props: { summary: () => { span: number; up: number; down: number } | null; clear: () => void; chip: () => Ink["chip"] }) {
  return (
    <If when={props.summary()}>
      {(s) => (
        <View
          class="absolute right-[18px] bottom-[22px] flex-row items-center gap-2 rounded-full pl-3 pr-1 py-1 border"
          style={{
            backgroundColor: props.chip().fill,
            borderColor: props.chip().line,
          }}
        >
          <Text testID="wave-selection" style={{ fontSize: FONT_SIZE.micro, color: props.chip().ink, fontVariant: ["tabular-nums"] }}>
            {t("wave.selected", { span: formatSpan(s().span), down: formatBytes(s().down), up: formatBytes(s().up) })}
          </Text>
          <ContentButton
            testID="wave-selection-clear"
            accessibilityLabel={t("wave.clear")}
            onPress={props.clear}
            hitSlop={platform.os === "ios" || platform.os === "android" ? touchSlop(CLEAR_SIZE, CLEAR_SIZE) : CLEAR_SLOP_POINTER}
            class="w-[18px] h-[18px] rounded-full items-center justify-center active:opacity-60"
            style={{ backgroundColor: props.chip().close }}
          >
            <Icon icon={Lucide.X} size={10} strokeWidth={2.4} color={() => props.chip().closeInk} />
          </ContentButton>
        </View>
      )}
    </If>
  );
}
