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
 * The ink of a day's number over its heat cell, or `null` where the cell is empty (the number is then the page's own
 * muted ink). The ramp is the same in the light and the dark, so this follows the cell's strength, not the appearance:
 * white over the deep end of the ramp, deep brown over the pale end.
 */
export function heatInk(bytes: number | null, max: number): string | null {
  if (bytes === null || bytes <= 0 || max <= 0) return null;
  return Math.sqrt(bytes / max) > 0.6 ? "#FFFFFF" : "#3A1A0C";
}

// ── Data series (the colors of what a chart means, apart from the page's own palette) ─────────────

/** `#rrggbb` as `rgba(...)`. */
function wash(hex: string, alpha: number): string {
  return `rgba(${channel(hex, 1)},${channel(hex, 3)},${channel(hex, 5)},${alpha})`;
}

export interface SeriesInk {
  down: string;
  up: string;
  live: string;
  /** The wash behind a chip written in `live`. */
  liveWash: string;
}

export function seriesInk(dark: boolean): SeriesInk {
  const k = dark ? "dark" : "light";
  return { down: SERIES.down[k], up: SERIES.up[k], live: SERIES.live[k], liveWash: wash(SERIES.live[k], 0.14) };
}
