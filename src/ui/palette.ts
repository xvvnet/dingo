// Dingo's brand and data colors as plain data: no runtime imports (only `theme.json`, which is data too), so a page, a
// canvas or a theme can take a color without taking another page's theme (and the runtime that comes with it) along.
//
// `theme.json` is the one place a color or a measure is written. NSH reads it as `nsh.json`'s `"theme"` (classes such
// as `bg-card`, `text-up`, `border-glass-line`; `token("up")`), and this module reads the same file for the places a
// class cannot reach (a canvas, a native menu, a test): `value(scheme, name)` and the tables built from it.

import theme from "./theme.json";

type Vars = Readonly<Record<string, string>>;

const VARS = theme.cssVars as unknown as { readonly theme: Vars; readonly light: Vars; readonly dark: Vars };

/** An appearance NSH shows. */
export type Scheme = "light" | "dark";

/** Every design token of `theme.json`, by name (the CSS variable without `--`). */
export type TokenName = keyof typeof theme.cssVars.theme | keyof typeof theme.cssVars.light | keyof typeof theme.cssVars.dark;

/** The tokens that are lengths in points: spacing, radii, type sizes, touch targets. */
export type LengthName = Extract<TokenName, `${"space" | "radius" | "type" | "touch" | "segment" | "column"}-${string}`>;

function resolve(name: string, all: Vars, seen: readonly string[] = []): string {
  const raw = all[name];
  if (raw === undefined) throw new Error(`theme token --${name} is not defined`);
  const alias = /^var\(--([a-z0-9-]+)\)$/.exec(raw);
  if (!alias) return raw;
  if (seen.includes(name)) throw new Error(`theme token --${name} refers to itself`);
  return resolve(alias[1], all, [...seen, name]);
}

const TABLES: Record<Scheme, Vars> = {
  light: { ...VARS.theme, ...VARS.light },
  dark: { ...VARS.theme, ...VARS.dark },
};

/** A token's value in `scheme`, as CSS writes it (`var()` aliases followed). Appearance-independent tokens are the same in both. */
export function value(scheme: Scheme, name: TokenName): string {
  return resolve(name, TABLES[scheme]);
}

/** Every token of `scheme` with its value, aliases followed. */
export function values(scheme: Scheme): Readonly<Record<string, string>> {
  return Object.fromEntries(Object.keys(TABLES[scheme]).map((name) => [name, resolve(name, TABLES[scheme])]));
}

/** A length token in points (`"16px"` is 16). */
export function length(name: LengthName): number {
  const raw = value("light", name);
  const match = /^(-?\d+(?:\.\d+)?)px$/.exec(raw);
  if (!match) throw new Error(`theme token --${name} is not a length in px: ${raw}`);
  return Number(match[1]);
}

/** Dingo's ember: three stops from deep orange to amber, and the cold blue that marks upload. */
export const EMBER = { deep: value("light", "brand-deep"), mid: value("light", "brand-mid"), light: value("light", "brand-light") } as const;
export const COLD = value("light", "cold");

/** What a surface writes and draws with: its fill, ink, two quieter inks, its hairline and a well (a track or a field). */
export interface Surface {
  surface: string;
  ink: string;
  muted: string;
  faint: string;
  line: string;
  well: string;
}

function surface(family: "glass-dark" | "glass-light" | "paper-light" | "paper-dark"): Surface {
  return {
    surface: value("light", `${family}-surface`),
    ink: value("light", `${family}-ink`),
    muted: value("light", `${family}-muted`),
    faint: value("light", `${family}-faint`),
    line: value("light", `${family}-line`),
    well: value("light", `${family}-well`),
  };
}

/** The dark glass's inks and lines (the desktop's overview, settings and login, and the phone's live card). */
export const GLASS: Surface = surface("glass-dark");
/** The light glass: frosted white over a light backdrop, in the same roles. */
export const GLASS_LIGHT: Surface = surface("glass-light");
/** The light paper (the flow page and the status bar's ink on it). */
export const PAPER: Surface = surface("paper-light");
/** The dark paper: the same page as an opaque charcoal sheet. */
export const PAPER_DARK: Surface = surface("paper-dark");

/** The four surfaces by kind and appearance: `SURFACES.glass.dark` is `GLASS`, `SURFACES.paper.light` is `PAPER`. */
export const SURFACES = {
  glass: { light: GLASS_LIGHT, dark: GLASS },
  paper: { light: PAPER, dark: PAPER_DARK },
} as const;

/** One color in each appearance. */
export interface Pair {
  readonly light: string;
  readonly dark: string;
}

function pair(name: TokenName): Pair {
  return { light: value("light", name), dark: value("dark", name) };
}

/**
 * What a chart's series mean, in each appearance: download (ember), upload (cold blue) and a connection still open
 * (a blue that reads on either card). These are data colors, not surface colors: a page takes its surfaces, ink and
 * brand from its own palette and the series from here, so neither has to know the other.
 */
export const SERIES = { down: pair("down"), up: pair("up"), live: pair("live") } as const;

/** What a state means, in each appearance: done and good, to look at, informing, and failed or destructive. */
export const STATUS = { success: pair("success"), warning: pair("warning"), info: pair("info"), danger: pair("destructive") } as const;
