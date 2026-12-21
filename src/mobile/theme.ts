// The phone and tablet palette: the system's grouped surfaces in light and dark, carrying Dingo's ember.
// The live card follows the appearance as every other card does: the desktop's dark glass in the dark, a light card
// with the same ember waveform in the light (`live`, and the waveform's own light ink in `ui/Wave`).
//
// `ui/theme.json` is the only place a color is written. NSH's own tokens (`bg-card`, `text-foreground`,
// `text-muted-foreground`, `border-border`, `text-destructive`, `text-primary`, ...) are published from it
// (`nsh.json`'s `"theme"`, repeated by `applyMobileTheme`), so the pages' classes and NSH's controls follow the same
// values; the roles with no NSH color class (the live card, a segmented control's thumb) are read from `palette()`.

import { colorScheme, computed, horizontalSizeClass, setTheme, windowSize } from "nsh";
import type { Theme } from "nsh";

import { COLD, EMBER, GLASS, SERIES, values } from "../ui/palette";
import type { Scheme } from "../ui/palette";
import { COLUMN_MAX, concentric, HAIRLINE, isDark, RADIUS, SPACE, THEME, TRACK_PADDING } from "../ui/tokens";

export { COLD, EMBER, GLASS };
export { concentric, HAIRLINE, isDark, RADIUS, SPACE, TRACK_PADDING };

/** The roles of a page, each the token of `theme.json` that holds it. */
const ROLES = {
  page: "background",
  card: "card",
  ink: "foreground",
  muted: "muted-foreground",
  faint: "faint",
  line: "border",
  fill: "fill",
  accent: "primary",
  danger: "destructive",
  good: "success",
  /** The live card: a light card, as the grouped cards below it, and the desktop's dark glass in the dark. */
  live: "live-card",
  /** The ember of the main button and the account's initial, the same in both appearances. */
  brand: "brand",
  /** What is written on the accent and the ember: white. */
  onAccent: "primary-foreground",
  /** A chosen cell's wash, behind its accent edge. */
  accentSoft: "primary-soft",
  /** A segmented control's track, its selected segment and that segment's edge and ink. */
  track: "track",
  thumb: "thumb",
  thumbEdge: "thumb-edge",
  thumbInk: "thumb-ink",
  /** The soft shadow under a notice. */
  shadow: "shadow",
} as const;

export type Palette = { readonly [K in keyof typeof ROLES]: string };

function table(scheme: Scheme): Palette {
  const all = values(scheme);
  return Object.fromEntries(Object.entries(ROLES).map(([role, token]) => [role, all[token]])) as unknown as Palette;
}

const LIGHT = table("light");
const DARK = table("dark");

/** The colors of the appearance shown (reactive). */
export const palette = computed<Palette>(() => (colorScheme() === "dark" ? DARK : LIGHT));

/** The mobile theme: Dingo's ember over the system's grouped surfaces, as NSH reads a theme (`setTheme`). */
export const mobileTheme: Theme = THEME;

let applied = false;

/** Install all mobile tokens once before the first frame. */
export function applyMobileTheme(): void {
  if (applied) return;
  applied = true;
  try {
    setTheme(mobileTheme);
  } catch (error) {
    console.warn("Dingo mobile theme was not applied", error);
  }
}

/**
 * The type of the mobile pages, by role, as NSH classes. The sizes are the system's (13 for a caption, 17 for a
 * headline), so a page names a role rather than a number. Colors come from the tokens beside them.
 */
export const TYPE = {
  /** A section's title and a caption beside a figure. */
  caption: "text-[13px]",
  /** A footnote under a section. */
  footnote: "text-[12px] leading-4",
  /** A line of help above a form. */
  help: "text-[13px] leading-[18px]",
  /** A row's value, on its right. */
  value: "text-[15px]",
  /** A row's label. */
  body: "text-[16px]",
  /** A title, a chevron or a check, an initial. */
  headline: "text-[17px]",
  /** The message of a notice, and the action beside it. */
  notice: "text-[14px] leading-5",
  action: "text-[14px] font-medium",
} as const;

/** What is written and drawn on the live card, in the appearance shown. */
export interface LiveInk {
  ink: string;
  muted: string;
  /** The big download rate, lit while the tunnel is up and dimmed while it is not. */
  rate: string;
  rateOff: string;
  /** Its unit, and the upload figure (cold blue, deep enough for white and light enough for the glass). */
  unit: string;
  up: string;
  peak: string;
  failed: string;
}

const LIVE_LIGHT: LiveInk = {
  ink: "#1D1D1F",
  muted: "rgba(60,60,67,0.62)",
  rate: "#1D1D1F",
  rateOff: "rgba(60,60,67,0.3)",
  unit: "rgba(60,60,67,0.6)",
  up: SERIES.up.light,
  peak: "rgba(29,29,31,0.88)",
  failed: "#D70015",
};

export const LIVE_DARK: LiveInk = {
  ink: GLASS.ink,
  muted: GLASS.muted,
  rate: "#FFE9DC",
  rateOff: "rgba(255,255,255,0.35)",
  unit: "rgba(255,255,255,0.6)",
  up: COLD,
  peak: "rgba(255,255,255,0.88)",
  failed: "#FF6B5E",
};

/** The ink of the live card in the appearance shown (reactive). */
export const liveInk = computed<LiveInk>(() => (isDark() ? LIVE_DARK : LIVE_LIGHT));

/** A tablet-wide window (iPad, not split narrow): two columns where they help (reactive). */
export const wide = computed(() => horizontalSizeClass() === "regular" && windowSize().width >= 700);

/** The widest a column of cards grows to, so lines stay readable on an iPad. */
export const MAX_COLUMN = COLUMN_MAX;
