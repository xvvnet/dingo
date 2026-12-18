// The live rate waveform: download rises in ember above the baseline, upload falls in cold blue below it.
// Hover (or the arrow keys) reads one moment; dragging (or Shift + arrows) selects a span and totals it.

import { Canvas, computed, effect, signal, Text, untracked, View, type ViewRef } from "nsh";
import { Button } from "nsh/base";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { formatBytes } from "../format";
import { series, type Point } from "../telemetry";
import { tunnel } from "./connection";
import { formatAgo, formatRate, formatSpan } from "./format";
import { COLD, EMBER, GLASS } from "./theme";

export type Range = "1m" | "5m" | "session";

/** The ranges of the picker. `label` is read where it is shown, so it follows the app's language. */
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

/** At most this many points are drawn: longer spans are averaged into buckets. */
const MAX_POINTS = 240;

interface Domain {
  from: number;
  to: number;
  points: Point[];
}

/** Averages `points` into at most `MAX_POINTS` buckets of equal time. */
function thin(points: Point[], from: number, to: number): Point[] {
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
function bytesBetween(points: Point[], a: number, b: number): { up: number; down: number } {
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

/** A smooth path through `pts` (midpoint quadratics, as the design draws it). */
function trace(cx: { moveTo(x: number, y: number): void; lineTo(x: number, y: number): void; quadraticCurveTo(a: number, b: number, c: number, d: number): void }, pts: [number, number][], move: boolean) {
  if (pts.length === 0) return;
  if (move) cx.moveTo(pts[0][0], pts[0][1]);
  else cx.lineTo(pts[0][0], pts[0][1]);
  for (let i = 1; i < pts.length - 1; i += 1) {
    cx.quadraticCurveTo(pts[i][0], pts[i][1], (pts[i][0] + pts[i + 1][0]) / 2, (pts[i][1] + pts[i + 1][1]) / 2);
  }
  if (pts.length > 1) cx.lineTo(pts[pts.length - 1][0], pts[pts.length - 1][1]);
}

/** Whether the system asks for reduced motion; when the host cannot say, the pulse runs (it is subtle and small). */
function reducedMotion(): boolean {
  try {
    const mm = (globalThis as { matchMedia?: (q: string) => { matches: boolean } }).matchMedia;
    return mm ? mm("(prefers-reduced-motion: reduce)").matches : false;
  } catch {
    return false;
  }
}

export function Wave(props: { range: () => Range; now: () => number }) {
  const width = signal(0);
  /** Ticks while the live head is on screen, to pulse its halo; it stays still under reduced motion. */
  const pulse = signal(0);
  effect(() => {
    if (!tunnel.on() || props.range() === "session" || reducedMotion()) return;
    const timer = setInterval(() => pulse.set(Date.now()), 66);
    return () => clearInterval(timer);
  });
  /** The moment under the pointer or the keyboard cursor, as an index into the drawn points. */
  const cursorAt = signal<{ range: Range; i: number } | null>(null);
  const cursor = computed(() => {
    const c = cursorAt();
    return c && c.range === props.range() ? c.i : null;
  });
  /** The selected span in epoch ms (anchor first), while dragging and after. */
  const selected = signal<{ range: Range; a: number; b: number } | null>(null);
  /** A new range starts clean: a span or a moment picked in another range is not shown. */
  const selection = Object.assign(
    computed(() => {
      const v = selected();
      return v && v.range === props.range() ? { a: v.a, b: v.b } : null;
    }),
    { set: (v: { a: number; b: number } | null) => selected.set(v && { range: untracked(props.range), ...v }) },
  );
  let dragging = false;
  /** Where a drag started, in the view; and the view's left edge in the window, to read drags' window positions. */
  let anchorX = 0;
  let pageX = 0;
  let node: ViewRef | undefined;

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

  const setCursor = (i: number | null) => cursorAt.set(i === null ? null : { range: untracked(props.range), i });
  const xOf = (d: Domain, at: number, w: number) => ((at - d.from) / Math.max(1, d.to - d.from)) * w;
  const atOf = (d: Domain, x: number, w: number) => d.from + (Math.min(Math.max(x, 0), w) / Math.max(1, w)) * (d.to - d.from);

  const nearest = (x: number): number | null => {
    const d = untracked(domain);
    const w = untracked(width);
    if (d.points.length === 0 || w <= 0) return null;
    let best = 0;
    let bestDx = Infinity;
    d.points.forEach((p, i) => {
      const dx = Math.abs(xOf(d, p.at, w) - x);
      if (dx < bestDx) {
        bestDx = dx;
        best = i;
      }
    });
    return best;
  };

  const scales = computed(() => {
    const d = domain();
    let md = 0;
    let mu = 0;
    for (const p of d.points) {
      if (p.at < d.from) continue;
      if (p.down > md) md = p.down;
      if (p.up > mu) mu = p.up;
    }
    return { down: Math.max(md * 1.15, 256 * 1024), up: Math.max(mu * 1.2, 40 * 1024), seen: md > 0 || mu > 0 };
  });

  const picked = computed(() => {
    const i = cursor();
    const d = domain();
    return i === null || i >= d.points.length ? null : { i, p: d.points[i], d };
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
    const d = domain();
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

  const draw = (cx: Parameters<Parameters<typeof Canvas>[0]["draw"]>[0], size: { width: number; height: number }) => {
    const w = size.width;
    const h = size.height;
    const d = domain();
    const sc = scales();
    const on = tunnel.on();
    const top = 12;
    const bottom = h - 20;
    const base = Math.round(top + (bottom - top) * 0.66);
    cx.clearRect(0, 0, w, h);

    // Grid: two faint dashed lines above the baseline, one scale label.
    cx.strokeStyle = "rgba(255,255,255,0.055)";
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
    cx.strokeStyle = "rgba(255,255,255,0.12)";
    cx.beginPath();
    cx.moveTo(0, base + 0.5);
    cx.lineTo(w, base + 0.5);
    cx.stroke();
    cx.font = "10px ui-monospace, Menlo, monospace";
    cx.fontVariantNumeric = "tabular-nums";
    cx.fillStyle = "rgba(235,235,245,0.32)";
    cx.textAlign = "right";
    // The scale label only means something once a positive rate has been drawn.
    if (sc.seen) cx.fillText(formatRate(sc.down * 0.67), w - 18, top + (base - top) * 0.33 - 4);

    // Time axis.
    const ax = axis();
    cx.fillStyle = GLASS.faint;
    cx.textBaseline = "bottom";
    cx.textAlign = "left";
    cx.fillText(ax[0], 18, h - 2);
    cx.textAlign = "center";
    if (ax[1]) cx.fillText(ax[1], w / 2, h - 2);
    cx.textAlign = "right";
    cx.fillText(ax[2], w - 18, h - 2);
    cx.textBaseline = "alphabetic";

    // The selected span, behind the lines.
    const s = selection();
    if (s) {
      const x1 = Math.max(0, xOf(d, Math.min(s.a, s.b), w));
      const x2 = Math.min(w, xOf(d, Math.max(s.a, s.b), w));
      if (x2 > x1) {
        cx.fillStyle = "rgba(255,138,61,0.13)";
        cx.fillRect(x1, top - 6, x2 - x1, bottom - top + 6);
        cx.fillStyle = "rgba(255,194,94,0.55)";
        cx.fillRect(x1, top - 6, 1, bottom - top + 6);
        cx.fillRect(x2 - 1, top - 6, 1, bottom - top + 6);
      }
    }

    const pts = d.points;
    const pd: [number, number][] = pts.map((p) => [xOf(d, p.at, w), base - (Math.min(p.down, sc.down) / sc.down) * (base - top)]);
    const pu: [number, number][] = pts.map((p) => [xOf(d, p.at, w), base + (Math.min(p.up, sc.up) / sc.up) * (bottom - base)]);
    if (pd.length === 1) {
      pd.unshift([0, pd[0][1]]);
      pu.unshift([0, pu[0][1]]);
    }

    if (pd.length > 1) {
      cx.globalAlpha = on ? 1 : tunnel.state() === "disconnecting" ? 0.7 : 0.35;
      // Download: ember area and a glowing ember line.
      const fill = cx.createLinearGradient(0, top, 0, base);
      fill.addColorStop(0, "rgba(255,120,64,0.55)");
      fill.addColorStop(0.6, "rgba(255,90,54,0.16)");
      fill.addColorStop(1, "rgba(255,90,54,0)");
      cx.beginPath();
      cx.moveTo(pd[0][0], base);
      trace(cx, pd, false);
      cx.lineTo(pd[pd.length - 1][0], base);
      cx.closePath();
      cx.fillStyle = fill;
      cx.fill();
      const line = cx.createLinearGradient(0, 0, w, 0);
      line.addColorStop(0, EMBER.deep);
      line.addColorStop(0.6, EMBER.mid);
      line.addColorStop(1, "#FFD27A");
      cx.save();
      cx.shadowColor = "rgba(255,110,60,0.65)";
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
      ufill.addColorStop(0, "rgba(100,210,255,0)");
      ufill.addColorStop(1, "rgba(100,210,255,0.30)");
      cx.beginPath();
      cx.moveTo(pu[0][0], base);
      trace(cx, pu, false);
      cx.lineTo(pu[pu.length - 1][0], base);
      cx.closePath();
      cx.fillStyle = ufill;
      cx.fill();
      cx.beginPath();
      trace(cx, pu, true);
      cx.strokeStyle = "rgba(120,215,255,0.85)";
      cx.lineWidth = 1.25;
      cx.stroke();
      cx.globalAlpha = 1;

      // The live head.
      if (on && props.range() !== "session") {
        const head = pd[pd.length - 1];
        // A slow pulse in the halo (1.6 s cycle); a still halo when the system asks for reduced motion.
        const k = reducedMotion() ? 0 : (1 - Math.cos(((pulse() % 1600) / 1600) * Math.PI * 2)) / 2;
        cx.beginPath();
        cx.arc(head[0] - 1, head[1], 7 + 4 * k, 0, Math.PI * 2);
        cx.fillStyle = `rgba(255,170,90,${(0.18 - 0.1 * k).toFixed(3)})`;
        cx.fill();
        cx.beginPath();
        cx.arc(head[0] - 1, head[1], 3, 0, Math.PI * 2);
        cx.fillStyle = "#FFE2B8";
        cx.fill();
      }
    }

    // Connecting: a warm glow along the baseline.
    if (tunnel.connecting()) {
      const glow = cx.createRadialGradient(w / 2, base, 0, w / 2, base, 90);
      glow.addColorStop(0, "rgba(255,180,100,0.5)");
      glow.addColorStop(1, "rgba(255,180,100,0)");
      cx.fillStyle = glow;
      cx.fillRect(w / 2 - 90, base - 45, 180, 90);
      cx.fillStyle = "rgba(255,200,140,0.9)";
      cx.fillRect(w / 2 - 45, base, 90, 1);
    }

    // The moment being read.
    const pk = picked();
    if (pk && pd.length > 1) {
      const offset = pd.length - pts.length;
      const x = pd[pk.i + offset][0];
      cx.strokeStyle = "rgba(255,255,255,0.28)";
      cx.lineWidth = 1;
      cx.beginPath();
      cx.moveTo(Math.round(x) + 0.5, 4);
      cx.lineTo(Math.round(x) + 0.5, bottom);
      cx.stroke();
      for (const [p, color] of [
        [pd[pk.i + offset], EMBER.light],
        [pu[pk.i + offset], COLD],
      ] as const) {
        cx.beginPath();
        cx.arc(p[0], p[1], 3.5, 0, Math.PI * 2);
        cx.fillStyle = color;
        cx.fill();
        cx.lineWidth = 2;
        cx.strokeStyle = "rgba(30,27,31,0.9)";
        cx.stroke();
      }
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

  const moveTo = (x: number, extend: boolean) => {
    const i = nearest(x);
    setCursor(i);
    if (extend) {
      const d = untracked(domain);
      const at = atOf(d, x, untracked(width));
      const s = untracked(selection);
      if (s) selection.set({ a: s.a, b: at });
    }
  };

  const step = (by: number, extend: boolean) => {
    const d = untracked(domain);
    if (d.points.length === 0) return;
    const current = untracked(cursor) ?? d.points.length - 1;
    const next = Math.min(d.points.length - 1, Math.max(0, current + by));
    if (extend) {
      const s = untracked(selection);
      selection.set({ a: s ? s.a : d.points[current].at, b: d.points[next].at });
    }
    setCursor(next);
  };

  return (
    <View class="flex-1 min-h-[132px] relative">
      <View
        testID="rate-wave"
        class="flex-1 relative rounded-lg focus-visible:ring-2 focus-visible:ring-[#FF5A36]/50"
        focusable
        role="image"
        accessibilityLabel={label()}
        accessibilityHint={t("wave.hint")}
        ref={(r: ViewRef) => (node = r)}
        onLayout={(e) => {
          width.set(e.bounds.size.width);
          void node?.measure().then((m) => {
            if (m) pageX = m.pagePosition.x;
          });
        }}
        onMouseMove={(e) => moveTo(e.position.x, dragging && e.pressedButton !== null)}
        onMouseLeave={() => {
          if (!dragging) setCursor(null);
        }}
        onPanStart={(e) => {
          const d = untracked(domain);
          const x = e.origin.x - pageX;
          dragging = true;
          anchorX = x;
          const at = atOf(d, x, untracked(width));
          selection.set({ a: at, b: at });
        }}
        onPanEnd={(e) => {
          dragging = false;
          const d = untracked(domain);
          const w = untracked(width);
          const s = untracked(selection);
          if (!s || Math.abs(e.translation.x) < 4) {
            selection.set(null);
            return;
          }
          selection.set({ a: s.a, b: atOf(d, anchorX + e.translation.x, w) });
          setCursor(nearest(anchorX + e.translation.x));
        }}
        onPress={() => {
          if (!dragging) selection.set(null);
        }}
        onMouseUp={() => {
          dragging = false;
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowLeft") step(-1, e.modifiers.shift);
          else if (e.key === "ArrowRight") step(1, e.modifiers.shift);
          else if (e.key === "Escape") {
            selection.set(null);
            setCursor(null);
          }
        }}
        onFocusOut={() => {
          if (!dragging) setCursor(null);
        }}
      >
        <Canvas class="absolute inset-0" accessibilityElementsHidden draw={draw} />
        <If when={picked()}>
          {(pk) => {
            const left = () => {
              const w = width();
              const x = xOf(pk().d, pk().p.at, w);
              return x < w / 2;
            };
            const x = () => xOf(pk().d, pk().p.at, width());
            return (
              <View
                testID="wave-tip"
                accessibilityLiveRegion="polite"
                class="absolute top-1 flex-row items-center gap-2 rounded-[9px] px-2.5 py-1.5 bg-[rgba(40,38,44,0.88)] border border-white/15 shadow-lg"
                style={left() ? { left: Math.min(x() + 10, Math.max(0, width() - 200)) } : { right: Math.min(width() - x() + 10, Math.max(0, width() - 200)) }}
              >
                <Text class="text-[11px] text-[rgba(235,235,245,0.5)]">{formatAgo(pk().d.to - pk().p.at)}</Text>
                <Text class="text-[11px] font-semibold text-[#FFC25E]" style={{ fontVariant: ["tabular-nums"] }}>
                  {`↓ ${formatRate(pk().p.down)}`}
                </Text>
                <Text class="text-[11px] font-semibold text-[#8FDCFF]" style={{ fontVariant: ["tabular-nums"] }}>
                  {`↑ ${formatRate(pk().p.up)}`}
                </Text>
              </View>
            );
          }}
        </If>
      </View>
      <SelectionBar summary={summary} clear={() => selection.set(null)} />
    </View>
  );
}

/** The selected span's length and bytes, with a button that clears it. Shown only while a span is selected. */
function SelectionBar(props: { summary: () => { span: number; up: number; down: number } | null; clear: () => void }) {
  return (
    <If when={props.summary()}>
      {(s) => (
        <View class="absolute right-[18px] bottom-[22px] flex-row items-center gap-2 rounded-full pl-3 pr-1 py-1 bg-[rgba(40,38,44,0.88)] border border-white/15">
          <Text testID="wave-selection" class="text-[11px] text-white/85" style={{ fontVariant: ["tabular-nums"] }}>
            {t("wave.selected", { span: formatSpan(s().span), down: formatBytes(s().down), up: formatBytes(s().up) })}
          </Text>
          <Button
            testID="wave-selection-clear"
            accessibilityLabel={t("wave.clear")}
            onPress={props.clear}
            class="w-[18px] h-[18px] rounded-full items-center justify-center bg-white/15 hover:bg-white/25"
          >
            <Text class="text-[10px] text-white">✕</Text>
          </Button>
        </View>
      )}
    </If>
  );
}
