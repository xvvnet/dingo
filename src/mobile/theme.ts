// The phone and tablet palette: the system's grouped surfaces in light and dark, carrying Dingo's ember.
// The live card follows the appearance as every other card does: the desktop's dark glass in the dark, a light card
// with the same ember waveform in the light (`live`, and the waveform's own light ink in `ui/Wave`).
//
// One table of roles (`LIGHT`, `DARK`) is the only place a color is written. NSH's own tokens (`bg-card`,
// `text-foreground`, `text-muted-foreground`, `border-border`, `text-destructive`, `text-primary`, ...) are
// published from it by `applyMobileTheme`, so the pages' classes and NSH's controls follow the same values; the
// roles with no NSH token (the faint ink, the live card, a segmented control's thumb) are read from `palette()`.

import { colorScheme, computed, horizontalSizeClass, setTheme, windowSize } from "nsh";
import type { Theme } from "nsh";
import { COLD, EMBER, GLASS } from "../ui/theme";

export { COLD, EMBER, GLASS } from "../ui/theme";

const LIGHT = {
  page: "#F2F2F7",
  card: "#FFFFFF",
  ink: "#1D1D1F",
  muted: "rgba(60,60,67,0.62)",
  faint: "rgba(60,60,67,0.32)",
  line: "rgba(60,60,67,0.18)",
  fill: "rgba(118,118,128,0.12)",
  accent: "#E8461F",
  danger: "#D70015",
  good: "#248A3D",
  /** The live card: a light card, as the grouped cards below it. */
  live: "#FFFFFF",
  /** The ember of the main button and the account's initial, the same in both appearances. */
  brand: EMBER.deep,
  /** What is written on the accent and the ember: white. */
  onAccent: "#FFFFFF",
  /** A chosen cell's wash, behind its accent edge. */
  accentSoft: "rgba(255,90,54,0.10)",
  /** A segmented control's track, its selected segment and that segment's edge and ink. */
  track: "rgba(118,118,128,0.12)",
  thumb: "#FFFFFF",
  thumbEdge: "transparent",
  thumbInk: "#000000",
  /** The soft shadow under a notice. */
  shadow: "#0000002e",
} as const;

const DARK = {
  page: "#000000",
  card: "#1C1C1E",
  ink: "rgba(255,255,255,0.92)",
  muted: "rgba(235,235,245,0.6)",
  faint: "rgba(235,235,245,0.3)",
  line: "rgba(84,84,88,0.6)",
  fill: "rgba(118,118,128,0.24)",
  accent: EMBER.deep,
  danger: "#FF6961",
  good: "#30D158",
  live: "#1E1B1F",
  brand: EMBER.deep,
  onAccent: "#FFFFFF",
  accentSoft: "rgba(255,90,54,0.10)",
  // A fill as dark as the card would not show which segment is selected: the track is stronger, the thumb lifted.
  track: "rgba(118,118,128,0.30)",
  thumb: "#636366",
  thumbEdge: "rgba(255,255,255,0.16)",
  thumbInk: "#FFFFFF",
  shadow: "#0000002e",
} as const;

export type Palette = { readonly [K in keyof typeof LIGHT]: string };

/** The colors of the appearance shown (reactive). */
export const palette = computed<Palette>(() => (colorScheme() === "dark" ? DARK : LIGHT));

/** Whether the dark appearance is shown (reactive). */
export const isDark = computed(() => colorScheme() === "dark");

/** The roles NSH's tokens name, in one appearance's values (what `bg-card`, `text-muted-foreground`, ... read). */
function tokens(p: Palette): Record<string, string> {
  return {
    background: p.page,
    foreground: p.ink,
    card: p.card,
    "card-foreground": p.ink,
    popover: p.card,
    "popover-foreground": p.ink,
    "muted-foreground": p.muted,
    border: p.line,
    primary: p.accent,
    "primary-foreground": p.onAccent,
    ring: p.brand,
    destructive: p.danger,
  };
}

/** The mobile theme: Dingo's ember over the system's grouped surfaces, as NSH reads a theme (`setTheme`). */
export const mobileTheme: Theme = { cssVars: { light: tokens(LIGHT), dark: tokens(DARK) } };

let applied = false;

/**
 * Makes the mobile theme the app's, once; called as the first mobile page mounts. It follows the desktop's
 * `applyTheme` (a theme replaces the one before it), so it carries that one's ember, and it is applied before the
 * first frame is drawn, so no page shows NSH's default colors first. A host that cannot set a theme keeps its own.
 */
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

/** The hairline between two rows of a card, inset to where their text starts: a width, its color is `border-border`. */
export const HAIRLINE = 0.5;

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
  up: "#0A6FD6",
  peak: "rgba(29,29,31,0.88)",
  failed: "#D70015",
};

const LIVE_DARK: LiveInk = {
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
export const MAX_COLUMN = 640;

/**
 * Spacing in points, on the system's 4-point grid. Every margin, padding and gap of the mobile pages is one of
 * these, so the screen edge, the card edge and the content inside it keep the same distances on every page.
 */
export const SPACE = {
  /** Screen edge to card, left and right (the system's inset-grouped margin); also the safe area's least. */
  page: 16,
  /** Card edge to its content, and where a row's text, a divider and a section's title start. */
  card: 16,
  /** Between two sections or cards on a page, and the room left between the last one and the tab bar. */
  section: 24,
  /** Between the controls and rows inside a card. */
  control: 12,
  /** Between a title or caption and what it names; small gaps. */
  compact: 8,
} as const;

/** The padding of a segmented track around its thumb. */
export const TRACK_PADDING = 2;

/** The radius of a shape inset by `inset` inside one of radius `outer`: both corners then share a center. */
export function concentric(outer: number, inset: number): number {
  return Math.max(0, outer - inset);
}

const CARD_RADIUS = 28;

/**
 * Corner radii in points, in iOS 26's large, concentric style. A shape that sits `SPACE.card` inside a card takes
 * `control`, and one that sits a segmented track's padding inside that takes `thumb`, so nested corners are
 * concentric by construction. Buttons and badges are capsules (`pill`), as the system's are.
 */
export const RADIUS = {
  /** A whole card: the live card, a grouped section, the graph. */
  card: CARD_RADIUS,
  /** A field, a segmented track or a choice cell: the card's corner inset by the card's padding. */
  control: concentric(CARD_RADIUS, SPACE.card),
  /** A segment's thumb inside its track: the control's corner inset by the track's padding. */
  thumb: concentric(concentric(CARD_RADIUS, SPACE.card), TRACK_PADDING),
  /** A small tile on a card, such as a day of the month. */
  compact: SPACE.compact,
  /** A cell of the week's heat map, too small for more than a soft edge. */
  cell: SPACE.compact / 2,
  /** A capsule: a button, a chip, a badge, a dot. Any value over half the shape's height rounds it fully. */
  pill: 999,
} as const;
