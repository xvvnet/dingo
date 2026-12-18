// Draws a finished layout on a Canvas 2D context. No state of its own: the caller passes what is hovered.
// Names, headings and the tooltip are read in the language shown when drawn (the canvas draws again when it
// changes); the text functions take an optional last `locale` for another.

import type { CanvasRenderingContext2D } from "nsh";
import { formatBytes, tr } from "../format";
import { connectionsLong, DIM_LABEL, dimLabel, displayLabel, formatWeight, tailLabel, type Hit, type Layout, type LLink, type LNode } from "./model";

export const INK = "#1D1D20";
export const MUTED = "#74747D";
const FAINT = "#9A9AA3";
const SANS = '-apple-system, "PingFang SC", "Helvetica Neue", sans-serif';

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

const NAME_FONT = (n: LNode) => `${n.members ? 400 : 500} 12px ${SANS}`;
const VALUE_FONT = `400 11px ${SANS}`;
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

function ribbon(cx: CanvasRenderingContext2D, lay: Layout, l: LLink, alpha: number): void {
  const a = lay.xl + lay.barW;
  const b = lay.xr;
  const m = (a + b) / 2;
  const g = cx.createLinearGradient(a, 0, b, 0);
  g.addColorStop(0, rgba(l.s.color, alpha));
  g.addColorStop(1, rgba(l.t.color, alpha));
  cx.beginPath();
  cx.moveTo(a, l.sy);
  cx.bezierCurveTo(m, l.sy, m, l.ty, b, l.ty);
  cx.lineTo(b, l.ty + l.h);
  cx.bezierCurveTo(m, l.ty + l.h, m, l.sy + l.h, a, l.sy + l.h);
  cx.closePath();
  cx.fillStyle = g;
  cx.fill();
}

export interface PaintState {
  hit: Hit | null;
  pointer: { x: number; y: number } | null;
}

export function paint(cx: CanvasRenderingContext2D, lay: Layout, state: PaintState): void {
  const { hit } = state;
  const strongLink = (l: LLink) => (hit?.kind === "link" ? hit.link === l : hit?.kind === "node" ? l.s === hit.node || l.t === hit.node : false);
  const lit = (n: LNode) => {
    if (!hit) return true;
    if (hit.kind === "node") return n === hit.node || lay.links.some((l) => (l.s === hit.node && l.t === n) || (l.t === hit.node && l.s === n));
    return n === hit.link.s || n === hit.link.t;
  };

  cx.fontVariantNumeric = "tabular-nums";

  // Column headings.
  cx.font = `500 11px ${SANS}`;
  cx.fillStyle = FAINT;
  cx.textBaseline = "middle";
  cx.textAlign = "right";
  cx.fillText(DIM_LABEL[lay.leftDim], lay.xl - 7, 10);
  cx.textAlign = "left";
  cx.fillText(DIM_LABEL.outbound, lay.xr + lay.barW + 7, 10);

  // Ribbons, the hovered one on top.
  const base = hit ? 0.07 : 0.3;
  for (const l of lay.links) if (!strongLink(l)) ribbon(cx, lay, l, base);
  for (const l of lay.links) if (strongLink(l)) ribbon(cx, lay, l, 0.58);

  // Bars and labels.
  for (const col of [lay.left, lay.right]) {
    for (const n of col) {
      const on = lit(n);
      cx.globalAlpha = on ? 1 : 0.32;
      cx.fillStyle = n.color;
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
      if (n.h >= 30) {
        cx.font = NAME_FONT(n);
        cx.fillStyle = n.members ? MUTED : INK;
        cx.fillText(fit(cx, name, room), tx, cy - 7);
        cx.font = VALUE_FONT;
        cx.fillStyle = MUTED;
        cx.fillText(value, tx, cy + 7);
      } else {
        cx.font = VALUE_FONT;
        const vw = cx.measureText(value).width;
        cx.font = NAME_FONT(n);
        const shown = fit(cx, name, room - vw - LABEL_GAP);
        const nw = cx.measureText(shown).width;
        cx.fillStyle = n.members ? MUTED : INK;
        cx.fillText(shown, isLeft ? tx - vw - LABEL_GAP : tx, cy);
        cx.font = VALUE_FONT;
        cx.fillStyle = MUTED;
        cx.fillText(value, isLeft ? tx : tx + nw + LABEL_GAP, cy);
      }
    }
  }
  cx.globalAlpha = 1;

  // Tooltip.
  if (hit && state.pointer) {
    const line = describe(hit, lay);
    cx.font = `400 11.5px ${SANS}`;
    const w = Math.min(lay.width - 8, cx.measureText(line).width + 20);
    const x = Math.max(4, Math.min(lay.width - w - 4, state.pointer.x - w / 2));
    const y = Math.max(2, state.pointer.y - 38);
    cx.shadowColor = "rgba(0,0,0,0.14)";
    cx.shadowBlur = 10;
    cx.shadowOffsetY = 2;
    cx.fillStyle = "#FFFFFF";
    cx.beginPath();
    cx.roundRect(x, y, w, 26, 7);
    cx.fill();
    cx.shadowColor = "transparent";
    cx.shadowBlur = 0;
    cx.shadowOffsetY = 0;
    cx.strokeStyle = "rgba(0,0,0,0.08)";
    cx.lineWidth = 1;
    cx.stroke();
    cx.fillStyle = INK;
    cx.textAlign = "left";
    cx.fillText(fit(cx, line, w - 20), x + 10, y + 13.5);
  }
}

/** The empty canvas: one muted line, centred. */
export function paintEmpty(cx: CanvasRenderingContext2D, width: number, height: number, message: string): void {
  cx.font = `400 12.5px ${SANS}`;
  cx.fillStyle = FAINT;
  cx.textAlign = "center";
  cx.textBaseline = "middle";
  cx.fillText(message, width / 2, height / 2);
}
