// Draws a finished layout on a Canvas 2D context. No state of its own: the caller passes what is hovered.
// Names, headings and the tooltip are read in the language shown when drawn (the canvas draws again when it
// changes); the text functions take an optional last `locale` for another.
//
// The look is the design's (design/dingo.html, the Sankey of 流向): ribbons that fade from the source's colour to
// the target's with a faint dotted course along them, 8-point bars rounded by 2.5, names in 11 points with a halo
// of the card's own colour so a ribbon never cuts a word, figures in 10.5 points mono, headings in 10.5 points.
// It is drawn for a light card (the desktop's, the default) or a dark one (`DARK`), each with the ink and the
// ribbon strengths that read on it.

import type { CanvasRenderingContext2D } from "nsh";
import { formatBytes, tr } from "../format";
import { length, PAPER, PAPER_DARK, value } from "../ui/palette";
import { connectionsLong, DIM_LABEL, dimLabel, displayLabel, formatWeight, tailLabel, type Hit, type Layout, type LLink, type LNode } from "./model";

// The graph's inks are the paper family's (`theme.json`): the light card's on the desktop, either appearance's on the phone.
/** Names and figures on the light card. */
export const INK = PAPER.ink;
/** Secondary text on the light card, 5.0:1 on white (the old grey of the empty line and headings was 2.7). */
export const MUTED = PAPER.muted;
const CARD_LIGHT = value("light", "card");
const CARD_DARK = value("dark", "card");
const SANS = '-apple-system, "PingFang SC", "Helvetica Neue", sans-serif';
const MONO = 'ui-monospace, "SF Mono", Menlo, monospace';

/** What a graph is drawn in on one kind of card. */
export interface PaintTheme {
  /** Names; figures and the tail's name; the column headings. */
  ink: string;
  muted: string;
  heading: string;
  /** The empty canvas's one line. */
  empty: string;
  /** The card's own colour, around each word. */
  halo: string;
  /** A ribbon's strength at rest, lit (hovered, or of the hovered node) and dimmed (the rest, while one is lit). */
  rest: number;
  lit: number;
  dim: number;
  /** The dotted course along a ribbon at rest and lit. */
  dots: number;
  /** What the nodes outside a lit one fall to. */
  fade: number;
  /** The tooltip. */
  tip: { fill: string; line: string; ink: string; shadow: string };
  /** A bar's colour on this card (the dark card lifts the greys, which would sink into it). */
  bar(color: string): string;
}

export const LIGHT: PaintTheme = {
  ink: INK,
  muted: PAPER.muted,
  heading: PAPER.muted,
  empty: PAPER.muted,
  halo: rgba(CARD_LIGHT, 0.95),
  rest: 0.34,
  lit: 0.62,
  dim: 0.07,
  dots: 0.5,
  fade: 0.3,
  tip: { fill: CARD_LIGHT, line: PAPER.line, ink: INK, shadow: "rgba(0,0,0,0.14)" },
  bar: (c) => c,
};

/** The greys and the deep blues of the bars, lifted to stay clear of a dark card. */
const LIFT: Record<string, string> = {
  "#5B6776": "#8E9BAE",
  "#9AA3AE": "#8A93A0",
  "#34607F": "#5E92BA",
  "#2F6DA8": "#5B96D0",
  "#C9552F": "#E2704A",
  "#D9482B": "#EE6244",
};

export const DARK: PaintTheme = {
  ink: PAPER_DARK.ink,
  muted: PAPER_DARK.muted,
  heading: PAPER_DARK.muted,
  empty: PAPER_DARK.muted,
  halo: rgba(CARD_DARK, 0.95),
  rest: 0.42,
  lit: 0.74,
  dim: 0.1,
  dots: 0.6,
  fade: 0.34,
  tip: { fill: "#2C2C2E", line: PAPER_DARK.line, ink: PAPER_DARK.ink, shadow: "rgba(0,0,0,0.5)" },
  bar: (c) => LIFT[c.toUpperCase()] ?? c,
};

/** What a page shows on the card the graph sits on: its ink, its muted ink and the card's own color. */
export interface Surface {
  ink: string;
  muted: string;
  card: string;
}

/**
 * `base` (the strengths, the lifted bars, the headings) drawn with a page's own surface: its ink for names and the
 * tooltip, its muted ink for figures, and its card's color for the halo around each word, so the canvas follows the
 * palette the page does and cannot drift from the card it is drawn on. Draws on a card whose color is `#rrggbb`
 * with the halo's 0.95; any other form of color is used as it is.
 */
export function onSurface(base: PaintTheme, surface: Surface): PaintTheme {
  const halo = /^#[0-9a-f]{6}$/i.test(surface.card) ? rgba(surface.card, 0.95) : surface.card;
  return { ...base, ink: surface.ink, muted: surface.muted, halo, tip: { ...base.tip, ink: surface.ink } };
}

/** `#rrggbb` as `rgba(...)`. */
export function rgba(hex: string, alpha: number): string {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${alpha})`;
}

/**
 * What a node is called on the page: the tail says how many values it holds, the engine's built-in labels
 * (直连, 默认 ...) read in the language shown, and a name of the user's own stays as it is.
 */
export function nodeName(n: LNode, locale?: string): string {
  return n.members ? tailLabel(n.members.length, locale) : displayLabel(n.dim, n.id, locale);
}

export function percent(part: number, whole: number): string {
  if (whole <= 0) return "0%";
  const p = (part / whole) * 100;
  return `${p >= 10 || p === 0 ? p.toFixed(0) : p.toFixed(1)}%`;
}

/** The tooltip line for what is hovered. */
export function describe(hit: Hit, lay: Layout, locale?: string): string {
  const w = (v: number) => formatWeight(lay.metric, v, locale);
  if (hit.kind === "node") {
    const n = hit.node;
    return lay.metric === "bytes"
      ? `${nodeName(n, locale)}  ${w(n.value)} · ${percent(n.value, lay.total)} · ${connectionsLong(n.count, locale)}`
      : `${nodeName(n, locale)}  ${w(n.value)} · ${percent(n.value, lay.total)} · ${formatBytes(n.bytes)}`;
  }
  const l = hit.link;
  return `${nodeName(l.s, locale)} → ${nodeName(l.t, locale)}  ${w(l.value)} · ${percent(l.value, lay.total)}`;
}

/** The graph as text, in drawing order: what a screen reader (and a test) can read of the canvas. */
export function summarize(lay: Layout, locale?: string): string {
  const column = (nodes: LNode[]) => nodes.map((n) => `${nodeName(n, locale)} ${formatWeight(lay.metric, n.value, locale)}`).join(tr("flow.list", undefined, locale));
  return tr("flow.outline", { dim: dimLabel(lay.leftDim, locale), left: column(lay.left), exit: dimLabel("outbound", locale), right: column(lay.right) }, locale);
}

const NAME_SIZE = length("type-micro");
const VALUE_SIZE = length("type-axis");
const TIP_FONT = `400 ${length("type-footnote")}px ${SANS}`;
const EMPTY_FONT = `400 ${length("type-caption")}px ${SANS}`;
const NAME_FONT = (n: LNode) => `${n.members ? 400 : 500} ${NAME_SIZE}px ${SANS}`;
const VALUE_FONT = `400 ${VALUE_SIZE}px ${MONO}`;
const LABEL_GAP = 6;
/** What a label asks of its column beside the text: the gap to the bar and the margin on the far side. */
const LABEL_PAD = 14;

/**
 * How wide each label column must be for every name to show whole. A node tall enough stacks name over value;
 * a thin one puts them on one line.
 */
export function measureLabels(cx: CanvasRenderingContext2D, lay: Layout): { l: number; r: number } {
  const need = { l: 0, r: 0 };
  for (const n of [...lay.left, ...lay.right]) {
    cx.font = VALUE_FONT;
    const vw = cx.measureText(formatWeight(lay.metric, n.value)).width;
    cx.font = NAME_FONT(n);
    const nw = cx.measureText(nodeName(n)).width;
    const w = (n.h >= 30 ? Math.max(nw, vw) : nw + LABEL_GAP + vw) + LABEL_PAD;
    if (Number.isFinite(w)) {
      if (n.side === 0) need.l = Math.max(need.l, w);
      else need.r = Math.max(need.r, w);
    }
  }
  return need;
}

function fit(cx: CanvasRenderingContext2D, s: string, maxW: number): string {
  if (maxW <= 0) return "";
  if (cx.measureText(s).width <= maxW) return s;
  const chars = Array.from(s);
  let lo = 0;
  let hi = chars.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (cx.measureText(`${chars.slice(0, mid).join("")}…`).width <= maxW) lo = mid;
    else hi = mid - 1;
  }
  return lo === 0 ? "" : `${chars.slice(0, lo).join("")}…`;
}

function ribbon(cx: CanvasRenderingContext2D, lay: Layout, l: LLink, alpha: number, theme: PaintTheme): void {
  const a = lay.xl + lay.barW;
  const b = lay.xr;
  const m = (a + b) / 2;
  const g = cx.createLinearGradient(a, 0, b, 0);
  g.addColorStop(0, rgba(theme.bar(l.s.color), alpha));
  g.addColorStop(1, rgba(theme.bar(l.t.color), alpha));
  cx.beginPath();
  cx.moveTo(a, l.sy);
  cx.bezierCurveTo(m, l.sy, m, l.ty, b, l.ty);
  cx.lineTo(b, l.ty + l.h);
  cx.bezierCurveTo(m, l.ty + l.h, m, l.sy + l.h, a, l.sy + l.h);
  cx.closePath();
  cx.fillStyle = g;
  cx.fill();
}

/** The design's dotted course along a ribbon's middle (dots 1.5 apart in 20), in the colour of its source; none on a hairline. */
function course(cx: CanvasRenderingContext2D, lay: Layout, l: LLink, alpha: number, theme: PaintTheme): void {
  if (l.h < 3) return;
  const a = lay.xl + lay.barW;
  const b = lay.xr;
  const m = (a + b) / 2;
  const y0 = l.sy + l.h / 2;
  const y1 = l.ty + l.h / 2;
  cx.save();
  cx.setLineDash([0.1, 17]);
  cx.lineCap = "round";
  cx.lineWidth = Math.min(2.6, Math.max(1.2, l.h * 0.22));
  cx.strokeStyle = rgba(theme.bar(l.s.color), alpha);
  cx.beginPath();
  cx.moveTo(a, y0);
  cx.bezierCurveTo(m, y0, m, y1, b, y1);
  cx.stroke();
  cx.restore();
}

/** A word with the design's halo: the card's colour 3 points around it, so a ribbon under it never cuts a letter. */
function word(cx: CanvasRenderingContext2D, text: string, x: number, y: number, ink: string, theme: PaintTheme): void {
  if (text === "") return;
  cx.save();
  cx.lineJoin = "round";
  cx.lineWidth = 3;
  cx.strokeStyle = theme.halo;
  cx.strokeText(text, x, y);
  cx.restore();
  cx.fillStyle = ink;
  cx.fillText(text, x, y);
}

export interface PaintState {
  hit: Hit | null;
  pointer: { x: number; y: number } | null;
  /** The card it is drawn on: `LIGHT` (the default) or `DARK`. */
  theme?: PaintTheme;
}

export function paint(cx: CanvasRenderingContext2D, lay: Layout, state: PaintState): void {
  const { hit } = state;
  const theme = state.theme ?? LIGHT;
  const strongLink = (l: LLink) => (hit?.kind === "link" ? hit.link === l : hit?.kind === "node" ? l.s === hit.node || l.t === hit.node : false);
  const lit = (n: LNode) => {
    if (!hit) return true;
    if (hit.kind === "node") return n === hit.node || lay.links.some((l) => (l.s === hit.node && l.t === n) || (l.t === hit.node && l.s === n));
    return n === hit.link.s || n === hit.link.t;
  };

  cx.fontVariantNumeric = "tabular-nums";

  // Column headings.
  cx.font = `400 ${VALUE_SIZE}px ${SANS}`;
  cx.fillStyle = theme.heading;
  cx.textBaseline = "middle";
  cx.textAlign = "right";
  cx.fillText(DIM_LABEL[lay.leftDim], lay.xl - 7, 10);
  cx.textAlign = "left";
  cx.fillText(DIM_LABEL.outbound, lay.xr + lay.barW + 7, 10);

  // Ribbons, the hovered one on top; the dotted course follows the ones that are not dimmed.
  const base = hit ? theme.dim : theme.rest;
  for (const l of lay.links) if (!strongLink(l)) ribbon(cx, lay, l, base, theme);
  for (const l of lay.links) if (strongLink(l)) ribbon(cx, lay, l, theme.lit, theme);
  for (const l of lay.links) if (!hit || strongLink(l)) course(cx, lay, l, strongLink(l) ? Math.min(1, theme.dots + 0.25) : theme.dots, theme);

  // Bars and labels.
  for (const col of [lay.left, lay.right]) {
    for (const n of col) {
      const on = lit(n);
      cx.globalAlpha = on ? 1 : theme.fade;
      cx.fillStyle = theme.bar(n.color);
      cx.beginPath();
      cx.roundRect(n.x, n.y, lay.barW, n.h, 2.5);
      cx.fill();

      const isLeft = n.side === 0;
      const room = (isLeft ? lay.labelL : lay.labelR) - LABEL_PAD;
      const tx = isLeft ? n.x - 7 : n.x + lay.barW + 7;
      const cy = n.y + n.h / 2;
      cx.textAlign = isLeft ? "right" : "left";
      const value = formatWeight(lay.metric, n.value);
      const name = nodeName(n);
      const nameInk = n.members ? theme.muted : theme.ink;
      if (n.h >= 30) {
        cx.font = NAME_FONT(n);
        word(cx, fit(cx, name, room), tx, cy - 7, nameInk, theme);
        cx.font = VALUE_FONT;
        word(cx, value, tx, cy + 7, theme.muted, theme);
      } else {
        cx.font = VALUE_FONT;
        const vw = cx.measureText(value).width;
        cx.font = NAME_FONT(n);
        const shown = fit(cx, name, room - vw - LABEL_GAP);
        const nw = cx.measureText(shown).width;
        word(cx, shown, isLeft ? tx - vw - LABEL_GAP : tx, cy, nameInk, theme);
        cx.font = VALUE_FONT;
        word(cx, value, isLeft ? tx : tx + nw + LABEL_GAP, cy, theme.muted, theme);
      }
    }
  }
  cx.globalAlpha = 1;

  // Tooltip.
  if (hit && state.pointer) {
    const line = describe(hit, lay);
    cx.font = TIP_FONT;
    const w = Math.min(lay.width - 8, cx.measureText(line).width + 20);
    const x = Math.max(4, Math.min(lay.width - w - 4, state.pointer.x - w / 2));
    const y = Math.max(2, state.pointer.y - 38);
    cx.shadowColor = theme.tip.shadow;
    cx.shadowBlur = 10;
    cx.shadowOffsetY = 2;
    cx.fillStyle = theme.tip.fill;
    cx.beginPath();
    cx.roundRect(x, y, w, 26, 7);
    cx.fill();
    cx.shadowColor = "transparent";
    cx.shadowBlur = 0;
    cx.shadowOffsetY = 0;
    cx.strokeStyle = theme.tip.line;
    cx.lineWidth = 1;
    cx.stroke();
    cx.fillStyle = theme.tip.ink;
    cx.textAlign = "left";
    cx.fillText(fit(cx, line, w - 20), x + 10, y + 13.5);
  }
}

/** The empty canvas: one muted line, centred. */
export function paintEmpty(cx: CanvasRenderingContext2D, width: number, height: number, message: string, theme: PaintTheme = LIGHT): void {
  cx.font = EMPTY_FONT;
  cx.fillStyle = theme.empty;
  cx.textAlign = "center";
  cx.textBaseline = "middle";
  cx.fillText(message, width / 2, height / 2);
}
