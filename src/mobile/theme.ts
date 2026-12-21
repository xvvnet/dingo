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

import { COLD, EMBER, GLASS, values } from "../ui/palette";
import type { Scheme } from "../ui/palette";
import { COLUMN_MAX, concentric, FONT_SIZE, HAIRLINE, isDark, LEADING, RADIUS, SPACE, THEME, TRACK_PADDING } from "../ui/tokens";

export { COLD, EMBER, GLASS };
export { concentric, HAIRLINE, isDark, RADIUS, SPACE, TRACK_PADDING };

/** The roles of a page, each the token of `theme.json` that holds it. */
const ROLES = {
  page: "background",
  card: "card",
  ink: "foreground",
  muted: "muted-foreground",
  faint: "faint",
  /** A field's placeholder: text, so 4.5:1 (`faint` is for what is not text). */
  placeholder: "placeholder",
  line: "border",
  fill: "fill",
  accent: "primary",
  danger: "destructive",
  good: "success",
  /** The live card: a light card, as the grouped cards below it, and the desktop's dark glass in the dark. */
  live: "live-card",
  /** The ember fill of the main button and the account's initial, under `onAccent` (`EMBER` is the decorative ember). */
  brand: "brand",
  /** What is written on the accent and the ember fill: white in the light, dark ink in the dark. */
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

/** A size and, where the role sets one, its line height, as the NSH classes that carry them. */
const size = (points: number, leading?: number) => (leading === undefined ? `text-[${points}px]` : `text-[${points}px] leading-[${leading}px]`);

/**
 * The type of the mobile pages, by role, as NSH classes. The sizes are `FONT_SIZE` and `LEADING` (`theme.json`'s
 * `type-*`: 13 for a caption, 17 for a headline), so a page names a role rather than a number. Colors come from the
 * tokens beside them. Text under 18 points is not large text: it keeps 4.5:1 against what it sits on.
 */
export const TYPE = {
  /** A section's title and a caption beside a figure. */
  caption: size(FONT_SIZE.caption),
  /** A footnote under a section. */
  footnote: size(FONT_SIZE.footnote, LEADING.footnote),
  /** A line of help above a form. */
  help: size(FONT_SIZE.caption, LEADING.help),
  /** A row's value, on its right. */
  value: size(FONT_SIZE.value),
  /** A row's label. */
  body: size(FONT_SIZE.body),
  /** A title, a chevron or a check, an initial. */
  headline: size(FONT_SIZE.headline),
  /** The message of a notice, and the action beside it. */
  notice: size(FONT_SIZE.notice, LEADING.notice),
  action: `${size(FONT_SIZE.notice)} font-medium`,
} as const;

/** What is written and drawn on the live card, in the appearance shown. */
export interface LiveInk {
  ink: string;
  muted: string;
  /** The big download rate, lit while the tunnel is up and dimmed while it is not. It is large text: 3:1 at least. */
  rate: string;
  rateOff: string;
  /** Its unit, and the upload figure (cold blue, deep enough for white and light enough for the glass). */
  unit: string;
  up: string;
  peak: string;
  failed: string;
}

/** Each field of `LiveInk`, the `live-*` token of `theme.json` that holds it (most are aliases of the page's own tokens). */
const LIVE_ROLES = {
  ink: "live-ink",
  muted: "live-muted",
  rate: "live-rate",
  rateOff: "live-rate-off",
  unit: "live-unit",
  up: "live-up",
  peak: "live-peak",
  failed: "live-failed",
} as const satisfies Record<keyof LiveInk, string>;

function liveTable(scheme: Scheme): LiveInk {
  const all = values(scheme);
  return Object.fromEntries(Object.entries(LIVE_ROLES).map(([role, token]) => [role, all[token]])) as unknown as LiveInk;
}

/** The live card's ink on its light card and on the desktop's dark glass. */
export const LIVE_LIGHT: LiveInk = liveTable("light");
export const LIVE_DARK: LiveInk = liveTable("dark");

/** The ink of the live card in the appearance shown (reactive). */
export const liveInk = computed<LiveInk>(() => (isDark() ? LIVE_DARK : LIVE_LIGHT));

/** A tablet-wide window (iPad, not split narrow): two columns where they help (reactive). */
export const wide = computed(() => horizontalSizeClass() === "regular" && windowSize().width >= 700);

/** The widest a column of cards grows to, so lines stay readable on an iPad. */
export const MAX_COLUMN = COLUMN_MAX;
