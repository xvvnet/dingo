import { Show, createEffect, createMemo, createSignal, onCleanup, onMount, type Accessor } from "solid-js";
import type { Language } from "../../shared";
import { DAY, HOUR, MIN, day, formatBytes, formatRate, hm, md, sameDay } from "../format";
import { t } from "../i18n";
import type { ChartSeriesData } from "../timeRange";

const TICK_STEPS = [
  MIN,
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
  2 * DAY,
  7 * DAY,
  14 * DAY,
] as const;

function niceStep(x: number): number {
  const e = Math.pow(10, Math.floor(Math.log10(x)));
  const f = x / e;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * e;
}

function withAlpha(color: string, alpha: number, fallback: string): string {
  const c = color.trim();
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(c);
  if (hex) {
    const raw = hex[1];
    const r = raw.length === 3 ? parseInt(raw[0] + raw[0], 16) : parseInt(raw.slice(0, 2), 16);
    const g = raw.length === 3 ? parseInt(raw[1] + raw[1], 16) : parseInt(raw.slice(2, 4), 16);
    const b = raw.length === 3 ? parseInt(raw[2] + raw[2], 16) : parseInt(raw.slice(4, 6), 16);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }
  const rgb = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)/i.exec(c);
  if (rgb) {
    return `rgba(${rgb[1]}, ${rgb[2]}, ${rgb[3]}, ${alpha})`;
  }
  return fallback;
}

export interface TrafficChartProps {
  data: Accessor<ChartSeriesData | null>;
  loading: Accessor<boolean>;
  lang: Accessor<Language>;
  active: Accessor<boolean>;
  onZoom?: (from: number, to: number) => void;
  onReset?: () => void;
}

interface DragState {
  x0: number;
  x1: number;
  moved: boolean;
  id: number;
}

export function TrafficChart(props: TrafficChartProps) {
  let wrapEl: HTMLDivElement | undefined;
  let canvasEl: HTMLCanvasElement | undefined;
  let tipEl: HTMLDivElement | undefined;

  const [hover, setHover] = createSignal(-1);
  const [tipLeft, setTipLeft] = createSignal(4);
  const [announceText, setAnnounceText] = createSignal("");

  const margin = { l: 58, r: 16, t: 16, b: 28 };
  let width = 0;
  let height = 0;
  let yMax = 1;
  let yStep = 1;
  let yUnit = 1;
  let unitName = "B";
  let drag: DragState | null = null;

  const plotW = () => Math.max(1, width - margin.l - margin.r);
  const plotH = () => Math.max(1, height - margin.t - margin.b);

  const countOf = (d: ChartSeriesData | null) => (d ? d.down.length : 0);

  const tx = (d: ChartSeriesData, time: number): number => {
    const c = d.down.length;
    const last = d.from + (c - 1) * d.bucket;
    return margin.l + (last === d.from ? 0.5 : (time - d.from) / (last - d.from)) * plotW();
  };

  const xi = (d: ChartSeriesData, i: number): number => tx(d, d.from + i * d.bucket);

  const ix = (d: ChartSeriesData, x: number): number => {
    const c = d.down.length;
    if (c < 2) return 0;
    return Math.max(0, Math.min(c - 1, Math.round(((x - margin.l) / plotW()) * (c - 1))));
  };

  const yv = (v: number): number => margin.t + plotH() * (1 - v / yMax);

  const computeScale = (d: ChartSeriesData | null) => {
    let max = 0;
    if (d) {
      for (let i = 0; i < d.down.length; i += 1) {
        max = Math.max(max, d.down[i], d.up[i]);
      }
    }
    const units = ["B", "KB", "MB", "GB", "TB"];
    let u = 0;
    let base = 1;
    while (max / base >= 1000 && u < units.length - 1) {
      base *= 1024;
      u += 1;
    }
    const m = max / base;
    yStep = m > 0 ? niceStep(m / 4) : 1;
    yMax = Math.max(yStep, Math.ceil((m * 1.08) / yStep) * yStep) * base;
    yUnit = base;
    unitName = units[u];
  };

  const yLabel = (j: number) => (j === 0 ? "0" : `${+(j * yStep).toFixed(2)} ${unitName}/s`);

  const readPalette = () => {
    const cs = wrapEl ? getComputedStyle(wrapEl) : null;
    const get = (name: string, fallback: string) => cs?.getPropertyValue(name).trim() || fallback;
    const line = get("--line", "#dedee3");
    return {
      down: get("--accent", "#ed5b34"),
      up: get("--tr-up", "#2f7fd1"),
      line,
      muted: get("--muted", "#8e8e98"),
      ink: get("--ink", "#1d1d20"),
      surface: get("--surface", "#ffffff"),
      grid: withAlpha(line, 0.65, "rgba(128, 128, 140, 0.14)"),
      gridSub: withAlpha(line, 0.38, "rgba(128, 128, 140, 0.08)"),
      fontFamily: cs?.fontFamily || getComputedStyle(document.body).fontFamily || "system-ui, sans-serif",
    };
  };

  const computeLayout = (ctx: CanvasRenderingContext2D, fontFamily: string) => {
    ctx.font = `11px ${fontFamily}`;
    const steps = Math.round(yMax / (yStep * yUnit));
    let maxW = 0;
    for (let j = 0; j <= steps; j += 1) {
      maxW = Math.max(maxW, ctx.measureText(yLabel(j)).width);
    }
    margin.l = Math.max(32, Math.ceil(maxW) + 18);
  };

  const draw = () => {
    if (!canvasEl) return;
    const ctx = canvasEl.getContext("2d");
    if (!ctx) return;

    ctx.clearRect(0, 0, width, height);
    const d = props.data();
    if (!d || width < 40 || height < 40) return;

    const pal = readPalette();
    computeLayout(ctx, pal.fontFamily);

    const c = d.down.length;
    const pw = plotW();
    const ph = plotH();
    const lang = props.lang();

    ctx.font = `11px ${pal.fontFamily}`;
    ctx.textBaseline = "middle";

    // Horizontal grid + Y labels
    const steps = Math.round(yMax / (yStep * yUnit));
    for (let j = 0; j <= steps; j += 1) {
      const v = j * yStep * yUnit;
      const y = Math.round(yv(v)) + 0.5;
      ctx.strokeStyle = j === 0 ? pal.line : pal.grid;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(margin.l, y);
      ctx.lineTo(margin.l + pw, y);
      ctx.stroke();

      ctx.fillStyle = pal.muted;
      ctx.textAlign = "right";
      ctx.fillText(yLabel(j), margin.l - 10, y);
    }

    // X ticks
    const span = d.to - d.from;
    const maxTicks = Math.max(2, Math.floor(pw / 92));
    let step: number = TICK_STEPS[TICK_STEPS.length - 1];
    for (const candidate of TICK_STEPS) {
      if (span / candidate <= maxTicks) {
        step = candidate;
        break;
      }
    }
    const tzOff = -new Date(d.from).getTimezoneOffset() * MIN;
    const t0 = Math.ceil((d.from + tzOff) / step) * step - tzOff;
    const lastAt = d.from + (c - 1) * d.bucket;

    ctx.textAlign = "center";
    ctx.fillStyle = pal.muted;
    for (let tick = t0; tick <= lastAt; tick += step) {
      const dt = new Date(tick);
      const x = tx(d, tick);
      const label = step >= DAY || (dt.getHours() === 0 && dt.getMinutes() === 0 && span > DAY) ? md(dt, lang) : hm(dt);
      if (x < margin.l + 14 || x > margin.l + pw - 14) continue;
      ctx.fillText(label, x, height - margin.b / 2 + 2);
      ctx.strokeStyle = pal.gridSub;
      ctx.beginPath();
      ctx.moveTo(Math.round(x) + 0.5, margin.t);
      ctx.lineTo(Math.round(x) + 0.5, margin.t + ph);
      ctx.stroke();
    }

    if (!c) return;

    const tracePath = (vals: readonly number[]) => {
      ctx.beginPath();
      for (let i = 0; i < vals.length; i += 1) {
        const x = xi(d, i);
        const y = yv(vals[i]);
        if (i > 0) ctx.lineTo(x, y);
        else ctx.moveTo(x, y);
      }
    };

    ctx.save();
    ctx.beginPath();
    ctx.rect(margin.l, margin.t - 2, pw, ph + 3);
    ctx.clip();
    ctx.lineJoin = "round";
    ctx.lineCap = "round";

    // Download series
    const gDown = ctx.createLinearGradient(0, margin.t, 0, margin.t + ph);
    gDown.addColorStop(0, withAlpha(pal.down, 0.26, "rgba(237,91,52,.26)"));
    gDown.addColorStop(1, withAlpha(pal.down, 0, "rgba(255,138,61,0)"));
    tracePath(d.down);
    ctx.lineTo(xi(d, c - 1), yv(0));
    ctx.lineTo(xi(d, 0), yv(0));
    ctx.closePath();
    ctx.fillStyle = gDown;
    ctx.fill();
    tracePath(d.down);
    ctx.strokeStyle = pal.down;
    ctx.lineWidth = 1.7;
    ctx.stroke();

    // Upload series
    const gUp = ctx.createLinearGradient(0, margin.t, 0, margin.t + ph);
    gUp.addColorStop(0, withAlpha(pal.up, 0.14, "rgba(47,127,209,.14)"));
    gUp.addColorStop(1, withAlpha(pal.up, 0, "rgba(47,127,209,0)"));
    tracePath(d.up);
    ctx.lineTo(xi(d, c - 1), yv(0));
    ctx.lineTo(xi(d, 0), yv(0));
    ctx.closePath();
    ctx.fillStyle = gUp;
    ctx.fill();
    tracePath(d.up);
    ctx.strokeStyle = pal.up;
    ctx.lineWidth = 1.4;
    ctx.stroke();
    ctx.restore();

    // Brush selection
    if (drag && drag.moved) {
      const a = Math.max(margin.l, Math.min(drag.x0, drag.x1));
      const b = Math.min(margin.l + pw, Math.max(drag.x0, drag.x1));
      ctx.fillStyle = withAlpha(pal.down, 0.1, "rgba(237,91,52,.1)");
      ctx.fillRect(a, margin.t, b - a, ph);
      ctx.fillStyle = withAlpha(pal.down, 0.55, "rgba(237,91,52,.55)");
      ctx.fillRect(Math.round(a), margin.t, 1, ph);
      ctx.fillRect(Math.round(b) - 1, margin.t, 1, ph);
    }

    // Hover indicator
    const hIdx = hover();
    if (hIdx >= 0 && hIdx < c) {
      const hx = Math.round(xi(d, hIdx)) + 0.5;
      ctx.strokeStyle = withAlpha(pal.ink, 0.28, "rgba(128,128,140,.35)");
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(hx, margin.t);
      ctx.lineTo(hx, margin.t + ph);
      ctx.stroke();

      const drawDot = (x: number, y: number, color: string) => {
        ctx.beginPath();
        ctx.arc(x, y, 4, 0, Math.PI * 2);
        ctx.fillStyle = pal.surface;
        ctx.fill();
        ctx.lineWidth = 2;
        ctx.strokeStyle = color;
        ctx.stroke();
      };
      drawDot(hx, yv(d.up[hIdx]), pal.up);
      drawDot(hx, yv(d.down[hIdx]), pal.down);
    }
  };

  const resize = () => {
    if (!wrapEl || !canvasEl) return;
    const rect = wrapEl.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    width = rect.width;
    height = rect.height;
    canvasEl.width = Math.max(1, Math.round(width * dpr));
    canvasEl.height = Math.max(1, Math.round(height * dpr));
    const ctx = canvasEl.getContext("2d");
    if (ctx) {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    draw();
  };

  const tipInfo = createMemo(() => {
    const hIdx = hover();
    const d = props.data();
    const lang = props.lang();
    if (hIdx < 0 || !d || hIdx >= d.down.length) return null;
    const at = d.from + hIdx * d.bucket;
    const end = at + d.bucket;
    const cs = Math.max(at, d.t0);
    const ce = Math.min(end, d.t1);
    const clipped = cs > at || ce < end;
    const ds = new Date(cs);
    const de = new Date(ce);
    const span = `${sameDay(ds, new Date()) ? "" : `${md(ds, lang)} `}${hm(ds)}–${hm(de)}`;
    const label = d.bucket >= DAY ? `${day(at, lang)}${clipped ? ` ${hm(ds)}–${hm(de)}` : ""}` : span;
    return {
      label,
      downRate: formatRate(d.down[hIdx]),
      downBytes: formatBytes(d.downB[hIdx]),
      upRate: formatRate(d.up[hIdx]),
      upBytes: formatBytes(d.upB[hIdx]),
      idx: hIdx,
    };
  });

  const isEmpty = createMemo(() => {
    const d = props.data();
    if (!d) return false;
    return !d.down.some((v, i) => v > 0 || d.up[i] > 0);
  });

  // Update tooltip position and redraw whenever data, lang, active, or hover changes.
  createEffect(() => {
    const d = props.data();
    void props.lang();
    const isActive = props.active();
    computeScale(d);
    if (hover() >= countOf(d)) {
      setHover(-1);
    }
    if (!isActive) return;
    if (width === 0) {
      resize();
      requestAnimationFrame(resize);
    } else {
      draw();
    }
  });

  createEffect(() => {
    const info = tipInfo();
    const d = props.data();
    if (!info || !d) {
      draw();
      return;
    }
    queueMicrotask(() => {
      const x = xi(d, info.idx);
      const tw = tipEl?.offsetWidth ?? 160;
      const left = x + 14 + tw > width - 4 ? x - 14 - tw : x + 14;
      setTipLeft(Math.max(4, left));
    });
    draw();
  });

  const announceCurrent = () => {
    const info = tipInfo();
    if (!info) return;
    setAnnounceText(t(props.lang(), "ch.announce", { t: info.label, d: info.downRate, u: info.upRate }));
  };

  const localX = (e: PointerEvent) => (canvasEl ? e.clientX - canvasEl.getBoundingClientRect().left : 0);

  const onPointerDown = (e: PointerEvent) => {
    const d = props.data();
    if (e.button !== 0 || !d || !d.down.length || !props.onZoom) return;
    const x = localX(e);
    if (x < margin.l || x > margin.l + plotW()) return;
    drag = { x0: x, x1: x, moved: false, id: e.pointerId };
    try {
      canvasEl?.setPointerCapture(e.pointerId);
    } catch {
      /* ignore */
    }
  };

  const onPointerMove = (e: PointerEvent) => {
    const d = props.data();
    if (!d || !d.down.length) return;
    const x = localX(e);
    if (drag) {
      drag.x1 = x;
      if (Math.abs(drag.x1 - drag.x0) > 4) drag.moved = true;
    }
    setHover(ix(d, x));
  };

  const onPointerUp = (e: PointerEvent) => {
    if (!drag) return;
    const d0 = drag;
    drag = null;
    try {
      canvasEl?.releasePointerCapture(e.pointerId);
    } catch {
      /* ignore */
    }
    const d = props.data();
    if (d && props.onZoom && d0.moved && Math.abs(d0.x1 - d0.x0) > 6) {
      const a = ix(d, Math.min(d0.x0, d0.x1));
      const b = ix(d, Math.max(d0.x0, d0.x1));
      if (b > a) {
        const zf = Math.max(d.from + a * d.bucket, d.t0);
        const zt = Math.min(d.from + (b + 1) * d.bucket, d.t1);
        if (zt > zf) {
          props.onZoom(zf, zt);
          return;
        }
      }
    }
    draw();
  };

  const onPointerCancel = () => {
    drag = null;
    draw();
  };

  const onPointerLeave = () => {
    if (!drag) setHover(-1);
  };

  const onKeyDown = (e: KeyboardEvent) => {
    const d = props.data();
    if (!d || !d.down.length) return;
    const c = d.down.length;
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault();
      const stepK = e.shiftKey ? 10 : 1;
      const cur = hover();
      const next =
        cur < 0
          ? e.key === "ArrowRight"
            ? 0
            : c - 1
          : Math.max(0, Math.min(c - 1, cur + (e.key === "ArrowRight" ? stepK : -stepK)));
      setHover(next);
      announceCurrent();
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      setHover(e.key === "Home" ? 0 : c - 1);
      announceCurrent();
    } else if (e.key === "Escape") {
      setHover(-1);
    }
  };

  onMount(() => {
    resize();

    if (typeof ResizeObserver === "function" && wrapEl) {
      const ro = new ResizeObserver(resize);
      ro.observe(wrapEl);
      onCleanup(() => ro.disconnect());
    } else {
      window.addEventListener("resize", resize);
      onCleanup(() => window.removeEventListener("resize", resize));
    }

    // Redraw when color-scheme or theme attribute changes
    if (typeof MutationObserver === "function") {
      const mo = new MutationObserver(() => draw());
      mo.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ["class", "data-theme", "style"],
      });
      onCleanup(() => mo.disconnect());
    }

    const mq = typeof window.matchMedia === "function" ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    if (mq) {
      const onThemeChange = () => draw();
      mq.addEventListener("change", onThemeChange);
      onCleanup(() => mq.removeEventListener("change", onThemeChange));
    }
  });

  return (
    <div
      ref={wrapEl}
      class="tr-chart"
      classList={{ "tr-chart-loading": props.loading() }}
      tabIndex={0}
      role="group"
      aria-roledescription={t(props.lang(), "ch.type")}
      aria-label={t(props.lang(), "ch.label")}
      aria-busy={props.loading()}
      onKeyDown={onKeyDown}
      onBlur={() => setHover(-1)}
    >
      <canvas
        ref={canvasEl}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerCancel}
        onPointerLeave={onPointerLeave}
        onDblClick={() => props.onReset?.()}
      />
      <Show when={isEmpty()}>
        <div class="tr-chart-ov">{t(props.lang(), "ch.empty")}</div>
      </Show>
      <div
        ref={tipEl}
        class="tr-tip"
        classList={{ "tr-tip-on": tipInfo() !== null }}
        style={{ left: `${tipLeft()}px` }}
        aria-hidden="true"
      >
        <Show when={tipInfo()}>
          {(info) => (
            <>
              <div class="tr-tip-t">{info().label}</div>
              <div>
                <i class="tr-dot-down" />
                <b>↓ {info().downRate}</b>
                <span>{info().downBytes}</span>
              </div>
              <div>
                <i class="tr-dot-up" />
                <b>↑ {info().upRate}</b>
                <span>{info().upBytes}</span>
              </div>
            </>
          )}
        </Show>
      </div>
      <div class="tr-vh" aria-live="polite">
        {announceText()}
      </div>
    </div>
  );
}
