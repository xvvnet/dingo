// ── Heat colors (the design's ember ramp) ──────────────────────────────────────

export const EMBER = "#FF5A36";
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
