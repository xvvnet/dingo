// ── Heat colors (the design's ember ramp) ──────────────────────────────────────

import { EMBER as EMBER_STOPS, SERIES } from "./palette";

export { SERIES };
/** The brand's ember, the one color of the current cell. */
export const EMBER = EMBER_STOPS.deep;
const RAMP = ["#F3E7DE", "#FFD0A3", "#FF9E5C", "#F2662B", "#C2381B", "#7E2412"] as const;
/** A cell with no traffic: faint on light and on dark. */
export const EMPTY_CELL = "rgba(128,128,136,0.14)";
export const FUTURE_EDGE = "rgba(128,128,136,0.22)";

function channel(hex: string, at: number): number {
  return parseInt(hex.slice(at, at + 2), 16);
}

/** The ember ramp at `t` in 0..1. */
export function ramp(t: number): string {
  const x = Math.min(1, Math.max(0, t)) * (RAMP.length - 1);
  const i = Math.min(RAMP.length - 2, Math.floor(x));
  const f = x - i;
  const a = RAMP[i];
  const b = RAMP[i + 1];
  const mix = (at: number) => Math.round(channel(a, at) + (channel(b, at) - channel(a, at)) * f);
  return `rgb(${mix(1)},${mix(3)},${mix(5)})`;
}

/** A heat cell's fill: the ramp on a square-root scale, so quiet hours still show. */
export function heat(bytes: number | null, max: number): string {
  if (bytes === null) return "transparent";
  if (bytes <= 0 || max <= 0) return EMPTY_CELL;
  return ramp(Math.sqrt(bytes / max));
}

/**
 * The two inks a number over a heat cell is written in: white over the deep end of the ramp, a near-black brown over the
 * pale end. The brown is as dark as it must be: no ink that reads as brown holds 4.5:1 over the ramp's orange stops
 * (they are the one place where neither white nor a lighter brown reaches it), so it goes to the edge of black.
 */
const INK_ON_DEEP = "#FFFFFF";
const INK_ON_PALE = "#0A0402";

/** A color's relative luminance (WCAG), from the 0..255 channels of an `rgb(...)` the ramp made. */
function luminance(rgb: readonly number[]): number {
  const [r, g, b] = rgb.map((v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** The luminance of the brown ink, against which a cell's own is compared (white's is 1). */
const PALE_LUMINANCE = luminance([channel(INK_ON_PALE, 1), channel(INK_ON_PALE, 3), channel(INK_ON_PALE, 5)]);

/**
 * The ink of a day's number over its heat cell, or `null` where the cell is empty (the number is then the page's own
 * muted ink). The ramp is the same in the light and the dark, so this follows the cell's own color, not the appearance:
 * of white and the dark brown, the one that reads better on the cell's actual fill (4.5:1 along the whole ramp, as text
 * must; a fixed cut-off in strength left white on the orange stops at 3:1).
 */
export function heatInk(bytes: number | null, max: number): string | null {
  if (bytes === null || bytes <= 0 || max <= 0) return null;
  const fill = ramp(Math.sqrt(bytes / max));
  const l = luminance(fill.match(/\d+/g)!.map(Number));
  const onWhite = 1.05 / (l + 0.05);
  const onBrown = (l + 0.05) / (PALE_LUMINANCE + 0.05);
  return onWhite >= onBrown ? INK_ON_DEEP : INK_ON_PALE;
}

// ── Data series (the colors of what a chart means, apart from the page's own palette) ─────────────

/**
 * Any color a theme token holds (`#rrggbb`, `#rrggbbaa`, `rgb(...)` or `rgba(...)`) with its opacity set to `alpha`
 * (0..1), as `rgba(...)`: a chart's fills and glows take their hue from a token and their strength from here. A color
 * of another form is returned as it is.
 */
export function tint(color: string, alpha: number): string {
  const hex = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})(?:[0-9a-f]{2})?$/i.exec(color);
  if (hex) return `rgba(${parseInt(hex[1], 16)},${parseInt(hex[2], 16)},${parseInt(hex[3], 16)},${alpha})`;
  const fn = /^rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)/i.exec(color);
  return fn ? `rgba(${fn[1]},${fn[2]},${fn[3]},${alpha})` : color;
}

/**
 * The strength of the wash behind a chip written in the live color, shared by `seriesInk`, the phone's flow pages and
 * the desktop flow page. At 14% the light blue `#2A649E` reads 4.54:1 on the page (`#F2F2F7`) and 5.03:1 on a card;
 * the dark blue reads 11.09:1 and 8.05:1. Every live chip uses this one value.
 */
export const LIVE_WASH = 0.14;

export interface SeriesInk {
  down: string;
  up: string;
  live: string;
  /** The wash behind a chip written in `live`. */
  liveWash: string;
}

export function seriesInk(dark: boolean): SeriesInk {
  const k = dark ? "dark" : "light";
  return { down: SERIES.down[k], up: SERIES.up[k], live: SERIES.live[k], liveWash: tint(SERIES.live[k], LIVE_WASH) };
}
