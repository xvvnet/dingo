// What the controls of `src/ui/controls` share: the surface a control sits on, and how big a finger is.
//
// A control never writes a color or a measure: its fills and edges are classes of `theme.json`'s tokens and its inks are
// the typed accessors of `../tokens`, so it follows the system's appearance as everything else does. The classes below
// are written whole, as the class scanner reads them.

import { platform } from "nsh";
import { colors, glass, paper, status, TOUCH } from "../tokens";

/**
 * Where a control sits, which says what its ink, well and line are:
 *   - `card`: the system's grouped page and its cards (the phone's pages, and the desktop's plain ones);
 *   - `glass`: glass that follows the system (the desktop's window and menu bar panel);
 *   - `paper`: paper that follows the system (the flow page).
 */
export type Surface = "card" | "glass" | "paper";

/** The classes of a surface: the fill of a field, track or chip, the hairline, and the page's own fill under a control. */
export const WELL: Record<Surface, string> = { card: "bg-fill", glass: "bg-glass-well", paper: "bg-paper-well" };
export const LINE: Record<Surface, string> = { card: "border-border", glass: "border-glass-line", paper: "border-paper-line" };
export const FILL: Record<Surface, string> = { card: "bg-card", glass: "bg-glass-well", paper: "bg-paper-well" };

/**
 * What a surface writes with, in the appearance shown (reactive: read it where a change should show). `placeholder` is
 * text, so it holds 4.5:1: the page's own placeholder token, or glass/paper's muted ink, which is their 4.5:1 text ink.
 */
export function inkOf(surface: Surface) {
  const s = surface === "glass" ? glass() : surface === "paper" ? paper() : null;
  return s
    ? { ink: s.ink, muted: s.muted, faint: s.faint, placeholder: s.muted }
    : { ink: colors().ink, muted: colors().muted, faint: colors().faint, placeholder: colors().placeholder };
}

/** The ink of an action that is the accent (a link), and of one that destroys. */
export const accentInk = () => colors().accent;
export const dangerInk = () => status().danger;

/** The focus ring the keyboard shows on what it reaches. */
export const RING = "focus-visible:ring-2 focus-visible:ring-ring";

// ── The finger ─────────────────────────────────────────────────────────────────────────────────────────────────────

/** The least a pressed target is on Android, in points (Material's 48 dp); iOS's is `TOUCH.min`. */
export const ANDROID_TOUCH = 48;

/** A phone or tablet: a finger presses, and the system's grouped look and sizes apply. */
export function isMobile(): boolean {
  return platform.os === "ios" || platform.os === "android";
}

/** The least side of what is pressed, in points: 44 on iOS, 48 on Android, none on a desktop (a pointer is exact). */
export function touchMin(): number {
  return platform.os === "android" ? ANDROID_TOUCH : platform.os === "ios" ? TOUCH.min : 0;
}

/** How far a target `visual` points high or wide reaches past itself, on each side, to be `least` points. */
export function reachFor(visual: number, least: number): number {
  return Math.max(0, Math.ceil((least - visual) / 2));
}

/** `reachFor` the finger's least size of the platform it runs on: the `hitSlop` of a target smaller than a finger. */
export function slop(visual: number): number {
  return reachFor(visual, touchMin());
}
