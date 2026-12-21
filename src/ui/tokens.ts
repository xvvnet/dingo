// Dingo's design tokens for code: one typed, reactive way to read what `theme.json` declares.
//
// `theme.json` (NSH reads it as `nsh.json`'s `"theme"`) is the only place a color or a measure is written. A page takes
// it in one of three ways, by what it is drawing:
//   - a class (`bg-card`, `text-muted-foreground`, `border-glass-line`, `text-up`, `p-(--space-page)`): the color or
//     length of the appearance shown, followed by NSH on the next frame when the system's appearance changes;
//   - these accessors (`colors()`, `glass()`, `traffic()`, ...): the same tokens as typed values for a style, a canvas
//     or a native menu, reactive as `colorScheme()` is, so an effect or a `computed` that reads one repaints itself;
//   - the plain data of `./palette` and the numbers below (`SPACE`, `RADIUS`, `FONT_SIZE`, `TOUCH`): for module level
//     code that runs before the first frame, and for tests.
//
// The system's appearance is followed live on the phone, the desktop window and the menu bar panel alike: nothing here
// sets `setColorScheme`, so `colorScheme()` is the system's until a user or a test says otherwise.

import { colorScheme, computed, token } from "nsh";
import type { Theme } from "nsh";

import { length, type Surface } from "./palette";
import theme from "./theme.json";

export { COLD, EMBER, GLASS, GLASS_LIGHT, PAPER, PAPER_DARK, SERIES, STATUS, SURFACES, value, values } from "./palette";
export type { Pair, Scheme, Surface, TokenName } from "./palette";

/** Dingo's theme as NSH reads it: the same declaration `nsh.json` points at, for `setTheme`. */
export const THEME: Theme = { cssVars: theme.cssVars };

/** Whether the dark appearance is shown (reactive). */
export const isDark = computed(() => colorScheme() === "dark");

// ── Measures: plain numbers in points, read from the same file ─────────────────────────────────────────────────────

/**
 * Spacing in points, on the system's 4-point grid. Every margin, padding and gap is one of these, so the screen edge,
 * the card edge and the content inside it keep the same distances on every page.
 */
export const SPACE = {
  /** Screen edge to card, left and right (the system's inset-grouped margin); also the safe area's least. */
  page: length("space-page"),
  /** Card edge to its content, and where a row's text, a divider and a section's title start. */
  card: length("space-card"),
  /** Between two sections or cards on a page, and the room left between the last one and the tab bar. */
  section: length("space-section"),
  /** Between the controls and rows inside a card. */
  control: length("space-control"),
  /** Between a title or caption and what it names; small gaps. */
  compact: length("space-compact"),
} as const;

/** The padding of a segmented track around its thumb. */
export const TRACK_PADDING = length("space-track");

/** The hairline between two rows of a card: a width, its color is `border-border`. */
export const HAIRLINE = length("space-hairline");

/** The radius of a shape inset by `inset` inside one of radius `outer`: both corners then share a center. */
export function concentric(outer: number, inset: number): number {
  return Math.max(0, outer - inset);
}

/**
 * Corner radii in points, in iOS 26's large, concentric style. A shape that sits `SPACE.card` inside a card takes
 * `control`, and one that sits a segmented track's padding inside that takes `thumb`, so nested corners are
 * concentric by construction. Buttons and badges are capsules (`pill`), as the system's are.
 */
export const RADIUS = {
  /** A whole card: the live card, a grouped section, the graph. */
  card: length("radius-card"),
  /** A field, a segmented track or a choice cell: the card's corner inset by the card's padding. */
  control: length("radius-control"),
  /** A segment's thumb inside its track: the control's corner inset by the track's padding. */
  thumb: length("radius-thumb"),
  /** A small tile on a card, such as a day of the month. */
  compact: length("radius-compact"),
  /** A cell of the week's heat map, too small for more than a soft edge. */
  cell: length("radius-cell"),
  /** A capsule: a button, a chip, a badge, a dot. Any value over half the shape's height rounds it fully. */
  pill: length("radius-pill"),
} as const;

/** Type sizes in points, by role. The mobile pages name the same roles as classes (`TYPE` in `mobile/theme`). */
export const FONT_SIZE = {
  /** A tray label, a chart's axis. */
  micro: length("type-micro"),
  /** A footnote under a section. */
  footnote: length("type-footnote"),
  /** A section's title and a caption beside a figure. */
  caption: length("type-caption"),
  /** The message of a notice, and the action beside it. */
  notice: length("type-notice"),
  /** A row's value, on its right. */
  value: length("type-value"),
  /** A row's label, and the text of a field. */
  body: length("type-body"),
  /** A title, a chevron or a check, an initial. */
  headline: length("type-headline"),
  /** A page's title. */
  title: length("type-title"),
  /** The big figure of a card: the live rate. */
  display: length("type-display"),
} as const;

/** The least size of what is pressed or touched, in points. */
export const TOUCH = {
  /** A row, a tab, an icon button: the system's minimum target. */
  min: length("touch-min"),
  /** A full width button. */
  button: length("touch-button"),
  /** A segment of a segmented control (the track around it is as tall as the hit area). */
  segment: length("segment-height"),
} as const;

/** The widest a column of cards grows to, so lines stay readable on an iPad. */
export const COLUMN_MAX = length("column-max");

// ── Colors: the tokens of the appearance shown, typed, reactive ────────────────────────────────────────────────────

/** The page and its cards: background, text, edges, fills and the brand, in the appearance shown. */
export interface Colors {
  /** The page behind the cards (`bg-background`). */
  page: string;
  /** A card, and what floats like one (`bg-card`, `bg-popover`). */
  card: string;
  /** The text of a page and of its cards (`text-foreground`). */
  ink: string;
  /** Secondary text (`text-muted-foreground`). */
  muted: string;
  /** Tertiary text: a hint, a disabled mark (`text-faint`). */
  faint: string;
  /** A hairline or a border (`border-border`). */
  line: string;
  /** The fill of a field, a track or a chip (`bg-fill`, `bg-muted`). */
  fill: string;
  /** The color of a link, a chosen item and a focused control: orange in the light, ember in the dark (`text-primary`). */
  accent: string;
  /** What is written on the accent (`text-primary-foreground`). */
  onAccent: string;
  /** A chosen cell's wash behind its accent edge (`bg-primary-soft`). */
  accentSoft: string;
  /** The ember of the main button and the account's initial, the same in both appearances (`bg-brand`). */
  brand: string;
  /** The focus ring (`ring-ring`). */
  ring: string;
  /** The shadow under a notice. */
  shadow: string;
}

/** The page's colors in the appearance shown (reactive). */
export const colors = computed<Colors>(() => ({
  page: token("background"),
  card: token("card"),
  ink: token("foreground"),
  muted: token("muted-foreground"),
  faint: token("faint"),
  line: token("border"),
  fill: token("fill"),
  accent: token("primary"),
  onAccent: token("primary-foreground"),
  accentSoft: token("primary-soft"),
  brand: token("brand"),
  ring: token("ring"),
  shadow: token("shadow"),
}));

/** What a state means (`text-success`, `text-warning`, `text-info`, `text-destructive`), in the appearance shown (reactive). */
export const status = computed(() => ({
  success: token("success"),
  warning: token("warning"),
  info: token("info"),
  danger: token("destructive"),
}));

/** What a chart's series mean (`text-down`, `bg-up/30`, `fill-live`): the traffic colors of the appearance shown (reactive). */
export const traffic = computed(() => ({
  down: token("down"),
  up: token("up"),
  live: token("live"),
  /** The chart's own sequence, for a series with no meaning of its own. */
  chart: [token("chart-1"), token("chart-2"), token("chart-3"), token("chart-4"), token("chart-5")] as const,
}));

/** A segmented control's colors in the appearance shown (reactive): the track, its selected thumb and the thumb's edge and ink. */
export const segment = computed(() => ({
  track: token("track"),
  thumb: token("thumb"),
  thumbEdge: token("thumb-edge"),
  thumbInk: token("thumb-ink"),
}));

function family(kind: "glass" | "paper" | "glass-dark" | "glass-light" | "paper-light" | "paper-dark"): Surface {
  return {
    surface: token(`${kind}-surface`),
    ink: token(`${kind}-ink`),
    muted: token(`${kind}-muted`),
    faint: token(`${kind}-faint`),
    line: token(`${kind}-line`),
    well: token(`${kind}-well`),
  };
}

/**
 * Glass that follows the system: dark glass in the dark, frosted white in the light (reactive). Classes:
 * `bg-glass-surface`, `text-glass-ink`, `text-glass-muted`, `text-glass-faint`, `border-glass-line`, `bg-glass-well`.
 */
export const glass = computed(() => family("glass"));

/**
 * Paper that follows the system: light paper in the light, dark paper in the dark (reactive). Classes:
 * `bg-paper-surface`, `text-paper-ink`, `text-paper-muted`, `text-paper-faint`, `border-paper-line`, `bg-paper-well`.
 */
export const paper = computed(() => family("paper"));

/**
 * The four fixed surfaces, for a page that is one of them whatever the appearance: the desktop's overview and login are
 * always dark glass, its flow page always light paper. Classes: `bg-glass-dark-surface`, `text-paper-light-ink`, ...
 */
export const fixed = {
  glassDark: computed(() => family("glass-dark")),
  glassLight: computed(() => family("glass-light")),
  paperLight: computed(() => family("paper-light")),
  paperDark: computed(() => family("paper-dark")),
} as const;
