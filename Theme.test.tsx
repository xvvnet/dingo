// `nsh test` for the unified theme: `src/ui/theme.json` is the one declaration (`nsh.json`'s `"theme"`), NSH publishes
// it as classes and typed tokens, `ui/palette` and `ui/tokens` read the same file, and the system's appearance reaches
// every one of them live: on the phone, the desktop window and the menu bar panel.

import { describe, expect, open, test } from "nsh/test";
import nsh from "./nsh.json";
import theme from "./src/ui/theme.json";
import { COLD, EMBER, GLASS, GLASS_LIGHT, length, PAPER, PAPER_DARK, SERIES, STATUS, SURFACES, value, values } from "./src/ui/palette";
import type { Scheme, TokenName } from "./src/ui/palette";
import { COLUMN_MAX, concentric, FONT_SIZE, HAIRLINE, LEADING, RADIUS, SPACE, THEME, TOUCH, TOUCH_TARGET, touchBox, touchSlop, touchTarget, TRACK_PADDING } from "./src/ui/tokens";
import { applyTheme } from "./src/ui/theme";
import { applyMobileTheme, LIVE_DARK, LIVE_LIGHT, mobileTheme, palette as mobilePalette, TYPE } from "./src/mobile/theme";
import { LIVE_WASH, seriesInk } from "./src/ui/heat";

const SCHEMES = ["light", "dark"] as const;
const FAMILIES = ["glass-dark", "glass-light", "paper-light", "paper-dark"] as const;
const PARTS = ["surface", "ink", "muted", "faint", "line", "well"] as const;
const HARNESS = "./src/ui/ThemeHarness.tsx";

// ── Colors as the test sees them ───────────────────────────────────────────────────────────────────────────────────

type Rgba = readonly [number, number, number, number];

/** A CSS color of the theme (`#rgb`, `#rrggbb`, `#rrggbbaa`, `rgba()`, `transparent`) as 0-255 channels and 0-1 alpha. */
function rgba(css: string): Rgba {
  const s = css.trim().toLowerCase();
  if (s === "transparent") return [0, 0, 0, 0];
  const hex = /^#([0-9a-f]{3,8})$/.exec(s);
  if (hex) {
    const h = hex[1].length <= 4 ? [...hex[1]].map((c) => c + c).join("") : hex[1];
    const n = (i: number) => parseInt(h.slice(i, i + 2), 16);
    return [n(0), n(2), n(4), h.length === 8 ? n(6) / 255 : 1];
  }
  const fn = /^rgba?\(([^)]+)\)$/.exec(s);
  if (fn) {
    const [r, g, b, a = "1"] = fn[1].split(",").map((x) => x.trim());
    return [Number(r), Number(g), Number(b), Number(a)];
  }
  throw new Error(`not a color the test reads: ${css}`);
}

/** What `app.viewStyle` and `app.spanStyle` report: `#rrggbbaa`, lower case. */
function seen(css: string): string {
  const [r, g, b, a] = rgba(css);
  return "#" + [r, g, b, Math.round(a * 255)].map((n) => Math.round(n).toString(16).padStart(2, "0")).join("");
}

function over(top: Rgba, under: Rgba): Rgba {
  const a = top[3] + under[3] * (1 - top[3]);
  const mix = (i: number) => (top[i] * top[3] + under[i] * under[3] * (1 - top[3])) / (a || 1);
  return [mix(0), mix(1), mix(2), a];
}

function luminance([r, g, b]: Rgba): number {
  const f = (c: number) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}

/**
 * The WCAG contrast ratio of `ink` over what it is drawn on: `under` lists the layers bottom first, the first an opaque
 * color and each next one laid over it (a card, then the field's fill, then a well), the ink itself last of all.
 */
function contrast(ink: string, ...under: string[]): number {
  let base = rgba(under[0]);
  for (const layer of under.slice(1)) base = over(rgba(layer), base);
  const fg = over(rgba(ink), base);
  const [hi, lo] = [luminance(fg), luminance(base)].sort((a, b) => b - a);
  return (hi + 0.05) / (lo + 0.05);
}

/** `expect` with a label: this version of `nsh/test` takes no message, so the label travels in the compared text. */
function same(label: string, actual: unknown, expected: unknown) {
  expect(`${label}: ${String(actual)}`).toBe(`${label}: ${String(expected)}`);
}
function differ(label: string, actual: unknown, other: unknown) {
  expect(`${label}: ${String(actual)}`).not.toBe(`${label}: ${String(other)}`);
}
function atLeast(label: string, actual: number, least: number) {
  expect(actual >= least ? "ok" : `${label}: ${actual.toFixed(2)} is under ${least}`).toBe("ok");
}

// ── The declaration ────────────────────────────────────────────────────────────────────────────────────────────────

describe("the declaration", () => {
  test("nsh.json points at the one theme file, and the mobile and desktop themes are that file", () => {
    expect(nsh.theme).toBe("src/ui/theme.json");
    expect(THEME.cssVars).toEqual(theme.cssVars);
    expect(mobileTheme).toBe(THEME);
    expect(() => {
      applyTheme();
      applyMobileTheme();
      applyMobileTheme();
    }).not.toThrow();
  });

  test("both appearances name the same tokens, so NSH never finds a color in one where the other has none", () => {
    expect(Object.keys(theme.cssVars.dark).sort()).toEqual(Object.keys(theme.cssVars.light).sort());
    for (const name of Object.keys(theme.cssVars.theme)) {
      expect(name in theme.cssVars.light).toBe(false);
      expect(name in theme.cssVars.dark).toBe(false);
    }
  });

  test("every token resolves in both appearances, to a color or to a length", () => {
    for (const scheme of SCHEMES) {
      const all = values(scheme);
      expect(Object.keys(all).length).toBeGreaterThan(100);
      for (const [name, v] of Object.entries(all)) {
        const label = `${scheme} ${name}`;
        expect(v.includes("var(") ? `${label}: ${v}` : "resolved").toBe("resolved");
        if (/^(space|radius|type|touch|segment|column)-/.test(name)) expect(/^-?\d+(\.\d+)?px$/.test(v) ? "length" : `${label}: ${v}`).toBe("length");
        else expect(() => rgba(v)).not.toThrow();
      }
    }
  });

  test("the roles of a design are all there: background, text, edge, state, traffic, surfaces, segments, measures", () => {
    const names: TokenName[] = [
      "background", "foreground", "card", "card-foreground", "popover", "popover-foreground", "muted", "muted-foreground", "faint", "fill",
      "border", "input", "ring", "primary", "primary-foreground", "primary-soft", "secondary", "accent", "destructive", "brand",
      "success", "warning", "info", "down", "up", "live", "chart-1", "chart-5", "live-card", "track", "thumb", "thumb-edge", "thumb-ink", "shadow",
      "glass-surface", "paper-surface", "glass-well", "paper-well",
      "space-page", "space-section", "radius-card", "radius-pill", "type-body", "type-display", "touch-min", "segment-height", "column-max",
    ];
    for (const scheme of SCHEMES) for (const name of names) same(`${scheme} ${name} is declared`, Boolean(value(scheme, name)), true);
  });
});

// ── The look that was shipped stays ────────────────────────────────────────────────────────────────────────────────

describe("what the pages import keeps its values", () => {
  test("the ember, the cold blue, the dark glass and the light paper are the ones 1.6.6 shipped", () => {
    expect(EMBER).toEqual({ deep: "#FF5A36", mid: "#FF8A3D", light: "#FFC25E" });
    expect(COLD).toBe("#8FDCFF");
    // Surfaces, inks and lines that were never a contrast problem are the shipped ones (the muted and faint inks that
    // were are listed in the next test).
    expect(GLASS.surface).toBe("rgba(30,27,31,0.74)");
    expect(GLASS.ink).toBe("rgba(255,255,255,0.92)");
    expect(GLASS.muted).toBe("rgba(235,235,245,0.56)");
    expect(GLASS.line).toBe("rgba(255,255,255,0.10)");
    expect(GLASS.well).toBe("rgba(255,255,255,0.07)");
    expect(PAPER.surface).toBe("rgba(251,250,248,0.97)");
    expect(PAPER.ink).toBe("#1d1d1f");
    expect(PAPER.line).toBe("rgba(0,0,0,0.09)");
    // The chart's data colors keep their meaning: download is the ember, upload is blue, a live connection a calmer blue.
    expect(SERIES.down).toEqual({ light: "#E8461F", dark: "#FF8A3D" });
    expect(SERIES.up).toEqual({ light: "#0A6FD6", dark: "#8FDCFF" });
    expect(SERIES.live).toEqual({ light: "#2A649E", dark: "#8FDCFF" });
    expect(seriesInk(true).up).toBe(COLD);
  });

  test("what changed for contrast is the muted and faint inks, the light accent, states and live blue, and the white-on-ember label, and nothing else", () => {
    const light = mobileTheme.cssVars.light as Record<string, string>;
    const dark = mobileTheme.cssVars.dark as Record<string, string>;
    expect(light).toMatchObject({ primary: "#C7370F", destructive: "#C70013", success: "#1B7431", warning: "#A64B00", info: "#0860C0", live: "#2A649E", "muted-foreground": "rgba(60,60,67,0.76)", faint: "rgba(60,60,67,0.60)" });
    expect(dark).toMatchObject({ primary: "#FF6B47", "primary-foreground": "#1D1D1F", faint: "rgba(235,235,245,0.44)", "muted-foreground": "rgba(235,235,245,0.6)" });
    expect(GLASS.faint).toBe("rgba(235,235,245,0.40)");
    expect(PAPER.muted).toBe("rgba(60,60,67,0.74)");
    expect(PAPER.faint).toBe("rgba(60,60,67,0.60)");
  });

  test("the phone's roles are the ones 1.6.6 shipped, in both appearances", () => {
    expect(mobileTheme.cssVars.light).toMatchObject({ background: "#F2F2F7", card: "#FFFFFF", foreground: "#1D1D1F", "primary-foreground": "#FFFFFF" });
    expect(mobileTheme.cssVars.dark).toMatchObject({ background: "#000000", card: "#1C1C1E", foreground: "rgba(255,255,255,0.92)", destructive: "#FF6961" });
    expect(STATUS.success.dark).toBe("#30D158");
    expect(STATUS.danger.dark).toBe("#FF6961");
    // The decorative ember is the one 1.6.6 shipped; the brand fill under a label is the ember in the dark, a deeper orange in the light.
    expect(value("dark", "brand")).toBe(EMBER.deep);
    expect(value("light", "brand")).toBe(value("light", "primary"));
    expect(value("dark", "ring")).toBe(EMBER.deep);
    expect(value("light", "ring")).toBe(value("light", "brand"));
  });

  test("the measures are the ones the phone's pages were built on", () => {
    expect(SPACE).toEqual({ page: 16, card: 16, section: 24, control: 12, compact: 8 });
    expect(TRACK_PADDING).toBe(2);
    expect(HAIRLINE).toBe(0.5);
    expect(RADIUS).toEqual({ card: 28, control: 12, thumb: 10, compact: 8, cell: 4, pill: 999 });
    expect(COLUMN_MAX).toBe(640);
  });
});

// ── What the theme adds ────────────────────────────────────────────────────────────────────────────────────────────

describe("glass and paper in both appearances", () => {
  test("each surface kind has a light and a dark member; the new two are the other half of the pair", () => {
    expect(SURFACES.glass.dark).toBe(GLASS);
    expect(SURFACES.glass.light).toBe(GLASS_LIGHT);
    expect(SURFACES.paper.light).toBe(PAPER);
    expect(SURFACES.paper.dark).toBe(PAPER_DARK);
    for (const part of PARTS) {
      expect(GLASS_LIGHT[part]).not.toBe(GLASS[part]);
      expect(PAPER_DARK[part]).not.toBe(PAPER[part]);
    }
  });

  test("the adaptive names follow the appearance: glass is dark in the dark, paper is dark in the dark", () => {
    for (const part of PARTS) {
      expect(value("light", `glass-${part}`)).toBe(value("light", `glass-light-${part}`));
      expect(value("dark", `glass-${part}`)).toBe(value("dark", `glass-dark-${part}`));
      expect(value("light", `paper-${part}`)).toBe(value("light", `paper-light-${part}`));
      expect(value("dark", `paper-${part}`)).toBe(value("dark", `paper-dark-${part}`));
    }
  });

  test("a fixed surface is the same in both appearances", () => {
    for (const family of FAMILIES) for (const part of PARTS) expect(value("light", `${family}-${part}`)).toBe(value("dark", `${family}-${part}`));
  });
});

// ── Contrast: every pair of ink and ground a page really draws ─────────────────────────────────────────────────────
//
// WCAG 2.2: text is 4.5:1 (1.4.3), large text 3:1 (24 px, or 18.7 px bold, and over), and what is not text but must be
// seen (a state's ring, an icon, a focus ring, a chart's bars) 3:1 (1.4.11). Each pair is computed on the ground it is
// really drawn on: the page, a card, a field's fill on a card, a chosen cell's wash on a card, the live card, and a
// translucent ink or fill composited over what is behind it. A pair is listed under the least it must reach.

const TEXT = 4.5;
const LARGE = 3;
const GRAPHIC = 3;

/** The grounds of a page in `scheme`, each as the layers drawn from the bottom. */
function grounds(scheme: Scheme) {
  const v = (name: TokenName) => value(scheme, name);
  return {
    page: [v("background")],
    card: [v("card")],
    "field on a card": [v("card"), v("fill")],
    "field on the page": [v("background"), v("fill")],
    "chosen cell on a card": [v("card"), v("primary-soft")],
  } as const;
}

describe("contrast: text, large text and graphics, on the grounds they are drawn on", () => {
  /** Fails with the pair, its ground and its ratio. */
  function reach(label: string, least: number, ink: string, ...under: string[]) {
    atLeast(label, contrast(ink, ...under), least);
  }

  for (const scheme of SCHEMES)
    test(`${scheme}: body text, secondary text, a placeholder and every state's text are 4.5:1 on the page, a card and a field`, () => {
      const v = (name: TokenName) => value(scheme, name);
      for (const [ground, under] of Object.entries(grounds(scheme)))
        for (const name of ["foreground", "muted-foreground", "placeholder", "destructive", "success", "warning", "info"] as const)
          reach(`${scheme} ${name} on ${ground}`, TEXT, v(name), ...under);
      // The live blue is a data series that is also written (a connection's time, a chip): on the page, a card and a field
      // on the page or a card.
      for (const ground of ["page", "card", "field on a card", "field on the page", "chosen cell on a card"] as const) reach(`${scheme} live on ${ground}`, TEXT, v("live"), ...grounds(scheme)[ground]);
      // The accent is a link and a text button: on the page, a card, a field on a card and a chosen cell. (A field on the
      // bare page, in the light, is the one ground it does not reach: 4.1; no page puts accent text there.)
      for (const ground of ["page", "card", "field on a card", "chosen cell on a card"] as const) reach(`${scheme} primary on ${ground}`, TEXT, v("primary"), ...grounds(scheme)[ground]);
      reach(`${scheme} card-foreground on card`, TEXT, v("card-foreground"), v("card"));
      reach(`${scheme} popover-foreground on popover`, TEXT, v("popover-foreground"), v("popover"));
      reach(`${scheme} secondary-foreground on secondary`, TEXT, v("secondary-foreground"), v("card"), v("secondary"));
      reach(`${scheme} accent-foreground on accent`, TEXT, v("accent-foreground"), v("card"), v("accent"));
    });

  for (const scheme of SCHEMES)
    test(`${scheme}: a button's label is 4.5:1 on its fill: the ember fill and the accent, the destructive one, a selected segment`, () => {
      const v = (name: TokenName) => value(scheme, name);
      reach(`${scheme} on the brand fill (the main button, the account's initial)`, TEXT, v("primary-foreground"), v("brand"));
      reach(`${scheme} on the accent`, TEXT, v("primary-foreground"), v("primary"));
      reach(`${scheme} on the destructive fill`, TEXT, v("primary-foreground"), v("destructive"));
      reach(`${scheme} a selected segment's label on its thumb`, TEXT, v("thumb-ink"), v("thumb"));
      reach(`${scheme} an unselected segment's label on its track`, TEXT, v("foreground"), v("card"), v("track"));
    });

  for (const scheme of SCHEMES)
    test(`${scheme}: what is not text but must be seen (a faint mark, the brand edge, the focus ring, a series) is 3:1 on the page and a card`, () => {
      const v = (name: TokenName) => value(scheme, name);
      for (const ground of ["page", "card", "field on a card", "field on the page"] as const) {
        const under = grounds(scheme)[ground];
        reach(`${scheme} faint on ${ground}`, GRAPHIC, v("faint"), ...under);
        reach(`${scheme} download on ${ground}`, GRAPHIC, v("down"), ...under);
        reach(`${scheme} upload on ${ground}`, GRAPHIC, v("up"), ...under);
      }
      for (const ground of ["page", "card"] as const) {
        const under = grounds(scheme)[ground];
        reach(`${scheme} brand on ${ground}`, GRAPHIC, v("brand"), ...under);
        reach(`${scheme} ring on ${ground}`, GRAPHIC, v("ring"), ...under);
        reach(`${scheme} accent on ${ground}`, GRAPHIC, v("primary"), ...under);
      }
      // Faint is not text, and the page's secondary text is the stronger ink: the two stay apart.
      expect(contrast(v("muted-foreground"), v("card")) > contrast(v("faint"), v("card")) ? "apart" : `${scheme}: muted is not stronger than faint`).toBe("apart");
    });

  test("the decorative ember is untouched: it carries no text and is not asked for a ratio", () => {
    expect(EMBER).toEqual({ deep: "#FF5A36", mid: "#FF8A3D", light: "#FFC25E" });
  });

  test("the live card: every ink 4.5:1 on its card, in both appearances, and the dimmed rate 3:1 as large text", () => {
    for (const [scheme, ink] of [["light", LIVE_LIGHT], ["dark", LIVE_DARK]] as const) {
      const card = value(scheme, "live-card");
      for (const role of ["ink", "muted", "rate", "unit", "up", "peak", "failed"] as const) reach(`${scheme} live ${role}`, TEXT, ink[role], card);
      // The rate is 34 to 48 points, semibold: large text. Off it only has to be seen as a dimmed dash.
      reach(`${scheme} live rateOff (large text)`, LARGE, ink.rateOff, card);
      expect(contrast(ink.rateOff, card) < contrast(ink.rate, card) ? "dimmer" : `${scheme}: the dimmed rate is not dimmer`).toBe("dimmer");
    }
  });

  test("a chip written in the live blue, over its own wash (`LIVE_WASH`), is 4.5:1 on the page and a card in both appearances", () => {
    // The phone draws the chip on the page (`background`), not on a card, with `seriesInk`'s `liveWash` (`LIVE_WASH` of `live`).
    for (const scheme of SCHEMES) {
      const live = value(scheme, "live");
      const wash = seriesInk(scheme === "dark").liveWash;
      expect(wash).toBe(`rgba(${rgba(live).slice(0, 3).join(",")},${LIVE_WASH})`);
      for (const ground of ["page", "card"] as const) reach(`${scheme} chip on ${ground}`, TEXT, live, ...grounds(scheme)[ground], wash);
    }
    // The desktop flow page follows the appearance on its page (`background`) and its cards, and its partial chip and the
    // active connection's time use the same live color and wash, in both appearances.
    for (const scheme of SCHEMES)
      for (const ground of [value(scheme, "background"), value(scheme, "card")])
        reach(`${scheme} desktop flow chip on ${ground}`, TEXT, value(scheme, "live"), ground, seriesInk(scheme === "dark").liveWash);
  });

  for (const scheme of SCHEMES)
    test(`${scheme}: the desktop flow page's inks are 4.5:1 on its sheet and its cards: the paper's ink and muted ink, a failed connection's detail, a step chip and the segmented controls`, () => {
      const v = (name: TokenName) => value(scheme, name);
      for (const ground of [[v("background")], [v("card")]]) {
        reach(`${scheme} paper ink`, TEXT, v("paper-ink"), ...ground);
        reach(`${scheme} paper muted (column heads, details, the empty line, a placeholder)`, TEXT, v("paper-muted"), ...ground);
        reach(`${scheme} paper faint is a mark, not text`, GRAPHIC, v("paper-faint"), ...ground);
        reach(`${scheme} a failed connection's detail`, TEXT, v("destructive"), ...ground);
        // The label of a step's chip is the paper's ink over its wash; the accent's cross is a mark.
        reach(`${scheme} step chip label`, TEXT, v("paper-ink"), ...ground, v("primary-soft"));
        reach(`${scheme} step chip cross`, GRAPHIC, v("primary"), ...ground, v("primary-soft"));
        // The range, grouping and metric controls: the chosen label on its thumb, the others (the paper's ink) on the track.
        reach(`${scheme} chosen segment`, TEXT, v("thumb-ink"), ...ground, v("track"), v("thumb"));
        reach(`${scheme} unchosen segment`, TEXT, v("paper-ink"), ...ground, v("track"));
        // The toolbar's buttons and the search field are written in the paper's ink over its well.
        reach(`${scheme} ink over the paper's well`, TEXT, v("paper-ink"), ...ground, v("paper-well"));
      }
      // The search field's well sits on a plate of the card's color, so its placeholder (the paper's muted ink) is read there:
      // on the bare page in the light it falls a hair under (4.43).
      reach(`${scheme} placeholder over the paper's well, on its card plate`, TEXT, v("paper-muted"), v("card"), v("paper-well"));
      reach(`${scheme} typed text over the paper's well, on its card plate`, TEXT, v("paper-ink"), v("card"), v("paper-well"));
    });

  test("glass and paper: the ink and the muted ink 4.5:1, the faint ink 3:1, each over the backdrop it is made for", () => {
    // glass-dark and paper-dark sit over dark ground (the dark window, the black page); glass-light is frosted white over a light one.
    const backdrops: Record<(typeof FAMILIES)[number], string[]> = {
      "glass-dark": ["#000000", "#1C1C1E", "#48484A"],
      "glass-light": ["#FFFFFF", "#F2F2F7"],
      "paper-light": ["#F2F2F7", "#FFFFFF"],
      "paper-dark": ["#000000", "#1C1C1E"],
    };
    for (const family of FAMILIES)
      for (const backdrop of backdrops[family]) {
        const v = (part: (typeof PARTS)[number]) => value("light", `${family}-${part}`);
        reach(`${family} ink over ${backdrop}`, TEXT, v("ink"), backdrop, v("surface"));
        reach(`${family} muted over ${backdrop}`, TEXT, v("muted"), backdrop, v("surface"));
        reach(`${family} faint over ${backdrop}`, GRAPHIC, v("faint"), backdrop, v("surface"));
      }
  });

  test("the adaptive glass and paper, as the phone and the tray show them, hold the same ratios", () => {
    for (const scheme of SCHEMES) {
      const v = (name: TokenName) => value(scheme, name);
      const backdrop = scheme === "dark" ? "#000000" : "#F2F2F7";
      for (const family of ["glass", "paper"] as const) {
        reach(`${scheme} ${family} ink`, TEXT, v(`${family}-ink`), backdrop, v(`${family}-surface`));
        reach(`${scheme} ${family} muted`, TEXT, v(`${family}-muted`), backdrop, v(`${family}-surface`));
        reach(`${scheme} ${family} faint`, GRAPHIC, v(`${family}-faint`), backdrop, v(`${family}-surface`));
      }
    }
  });
});

describe("measures", () => {
  test("corners are concentric by construction, and the type scale rises", () => {
    expect(RADIUS.control).toBe(concentric(RADIUS.card, SPACE.card));
    expect(RADIUS.thumb).toBe(concentric(RADIUS.control, TRACK_PADDING));
    expect(RADIUS.compact).toBe(SPACE.compact);
    expect(RADIUS.cell).toBe(SPACE.compact / 2);
    const sizes = Object.values(FONT_SIZE);
    expect([...sizes].sort((a, b) => a - b)).toEqual(sizes);
  });

  test("the type roles are the sizes and line heights of theme.json, nothing written twice", () => {
    expect(TYPE).toEqual({
      caption: `text-[${FONT_SIZE.caption}px]`,
      footnote: `text-[${FONT_SIZE.footnote}px] leading-[${LEADING.footnote}px]`,
      help: `text-[${FONT_SIZE.caption}px] leading-[${LEADING.help}px]`,
      value: `text-[${FONT_SIZE.value}px]`,
      body: `text-[${FONT_SIZE.body}px]`,
      headline: `text-[${FONT_SIZE.headline}px]`,
      notice: `text-[${FONT_SIZE.notice}px] leading-[${LEADING.notice}px]`,
      action: `text-[${FONT_SIZE.notice}px] font-medium`,
    });
    // ... and they are the sizes 1.6.6 shipped.
    expect(TYPE.caption).toBe("text-[13px]");
    expect(TYPE.footnote).toBe("text-[12px] leading-[16px]");
    expect(TYPE.help).toBe("text-[13px] leading-[18px]");
    expect(TYPE.value).toBe("text-[15px]");
    expect(TYPE.body).toBe("text-[16px]");
    expect(TYPE.headline).toBe("text-[17px]");
    expect(TYPE.notice).toBe("text-[14px] leading-[20px]");
    expect(TYPE.action).toBe("text-[14px] font-medium");
  });

  test("the live card's ink is the live-* tokens of theme.json: aliases of the page's own where they are the same ink", () => {
    for (const [scheme, ink] of [["light", LIVE_LIGHT], ["dark", LIVE_DARK]] as const) {
      same(`${scheme} ink`, ink.ink, value(scheme, "live-ink"));
      same(`${scheme} muted`, ink.muted, value(scheme, "live-muted"));
      same(`${scheme} rate`, ink.rate, value(scheme, "live-rate"));
      same(`${scheme} rateOff`, ink.rateOff, value(scheme, "live-rate-off"));
      same(`${scheme} unit`, ink.unit, value(scheme, "live-unit"));
      same(`${scheme} up`, ink.up, value(scheme, "live-up"));
      same(`${scheme} peak`, ink.peak, value(scheme, "live-peak"));
      same(`${scheme} failed`, ink.failed, value(scheme, "live-failed"));
    }
    same("light ink is the page's", LIVE_LIGHT.ink, value("light", "foreground"));
    same("light muted is the page's", LIVE_LIGHT.muted, value("light", "muted-foreground"));
    same("light unit is the page's muted", LIVE_LIGHT.unit, value("light", "muted-foreground"));
    same("light up is the upload series", LIVE_LIGHT.up, SERIES.up.light);
    same("light failed is the destructive", LIVE_LIGHT.failed, value("light", "destructive"));
    same("dark ink is the dark glass's", LIVE_DARK.ink, GLASS.ink);
    same("dark muted is the dark glass's", LIVE_DARK.muted, GLASS.muted);
    same("dark up is the cold blue", LIVE_DARK.up, COLD);
  });

  test("a touch target is at least the system's 44 points on iOS and 48 dp on Android, and TOUCH keeps its 1.6.6 values", () => {
    expect(TOUCH).toEqual({ min: 44, button: 50, segment: 30 });
    expect(TOUCH.button).toBeGreaterThanOrEqual(TOUCH.min);
    expect(length("touch-min")).toBe(TOUCH.min);
    expect(TOUCH_TARGET).toEqual({ ios: 44, android: 48 });
    expect(length("touch-ios")).toBe(TOUCH_TARGET.ios);
    expect(length("touch-android")).toBe(TOUCH_TARGET.android);
    same("android", touchTarget("android"), 48);
    same("ios", touchTarget("ios"), 44);
    for (const os of ["macos", "windows", "linux", "web"]) same(os, touchTarget(os), 44);
  });

  test("hitSlop makes up what a small control lacks, evenly on the short axis, and a big enough one takes none", () => {
    expect(touchSlop(30, 30, "ios")).toEqual({ left: 7, right: 7, top: 7, bottom: 7 });
    expect(touchSlop(30, 30, "android")).toEqual({ left: 9, right: 9, top: 9, bottom: 9 });
    expect(touchSlop(200, 30, "android")).toEqual({ left: 0, right: 0, top: 9, bottom: 9 });
    expect(touchSlop(44, 44, "ios")).toBeUndefined();
    expect(touchSlop(44, 44, "android")).toEqual({ left: 2, right: 2, top: 2, bottom: 2 });
    expect(touchSlop(48, 60, "android")).toBeUndefined();
    expect(touchSlop(TOUCH.segment, TOUCH.segment, "android")).toEqual({ left: 9, right: 9, top: 9, bottom: 9 });
    expect(touchBox("android")).toEqual({ minWidth: 48, minHeight: 48 });
    expect(touchBox("ios")).toEqual({ minWidth: 44, minHeight: 44 });
  });
});

// ── Live appearance: classes, typed tokens and plain data agree, and follow the system while the app runs ──────────

const PLATFORMS = ["ios", "android", "macos", "windows"] as const;

/** What each class swatch of the harness is, by the token it names. */
const BACKGROUNDS: Record<string, TokenName> = {
  "c-card": "card",
  "c-fill": "fill",
  "c-primary": "primary",
  "c-primary-soft": "primary-soft",
  "c-brand": "brand",
  "c-track": "track",
  "c-thumb": "thumb",
  "c-live-card": "live-card",
  "c-success": "success",
  "c-warning": "warning",
  "c-info": "info",
  "c-destructive": "destructive",
  "c-down": "down",
  "c-up": "up",
  "c-live": "live",
  "c-glass": "glass-surface",
  "c-glass-well": "glass-well",
  "c-glass-dark": "glass-dark-surface",
  "c-glass-light": "glass-light-surface",
  "c-paper": "paper-surface",
  "c-paper-well": "paper-well",
  "c-paper-light": "paper-light-surface",
  "c-paper-dark": "paper-dark-surface",
  "a-page": "background",
  "a-card": "card",
  "a-accent": "primary",
  "a-success": "success",
  "a-down": "down",
  "a-up": "up",
  "a-thumb": "thumb",
  "a-glass": "glass-surface",
  "a-paper": "paper-surface",
  "a-glass-dark": "glass-dark-surface",
  "a-paper-dark": "paper-dark-surface",
};

const INKS: Record<string, TokenName> = {
  "text-foreground": "foreground",
  "text-muted-foreground": "muted-foreground",
  "text-faint": "faint",
  "text-placeholder": "placeholder",
  "text-primary": "primary",
  "text-destructive": "destructive",
  "text-down": "down",
  "text-up": "up",
  "text-live": "live",
  "text-glass-ink": "glass-ink",
  "text-glass-muted": "glass-muted",
  "text-glass-faint": "glass-faint",
  "text-paper-ink": "paper-ink",
  "text-paper-muted": "paper-muted",
  "text-glass-dark-ink": "glass-dark-ink",
  "text-glass-light-ink": "glass-light-ink",
  "text-paper-light-ink": "paper-light-ink",
  "text-paper-dark-ink": "paper-dark-ink",
};

async function harness(platform: (typeof PLATFORMS)[number], colorScheme: Scheme) {
  return open(HARNESS, { platform, width: platform === "ios" || platform === "android" ? 390 : 420, height: 1400, locale: "en-US", colorScheme });
}

/** Every swatch shows the declared value of the appearance now shown. */
function expectShowing(app: Awaited<ReturnType<typeof harness>>, scheme: Scheme, where: string) {
  same(`${where} page`, app.viewStyle("id:root")?.backgroundColor, seen(value(scheme, "background")));
  for (const [id, name] of Object.entries(BACKGROUNDS)) same(`${where} ${id}`, app.viewStyle(`id:${id}`)?.backgroundColor, seen(value(scheme, name)));
  for (const [label, name] of Object.entries(INKS)) same(`${where} ${label}`, app.spanStyle(`text:${label}`).color, seen(value(scheme, name)));
}

describe("the appearance reaches classes and typed tokens, and flips with the system", () => {
  for (const platform of PLATFORMS)
    test(`${platform}: light, then dark and back, without reopening`, async () => {
      const app = await harness(platform, "light");
      expectShowing(app, "light", `${platform} light`);
      await app.setColorScheme("dark");
      expectShowing(app, "dark", `${platform} dark`);
      expect(app.texts()).toContain("dark");
      await app.setColorScheme("light");
      expectShowing(app, "light", `${platform} light again`);
    });

  for (const platform of PLATFORMS)
    test(`${platform}: the live card's ink follows the appearance, and the touch target is the platform's`, async () => {
      const app = await harness(platform, "light");
      same(`${platform} target`, app.texts().includes(platform === "android" ? "touch 48" : "touch 44"), true);
      for (const [scheme, ink] of [["light", LIVE_LIGHT], ["dark", LIVE_DARK], ["light", LIVE_LIGHT]] as const) {
        await app.setColorScheme(scheme);
        same(`${platform} ${scheme} live rate`, app.spanStyle("text:live-rate").color, seen(ink.rate));
        same(`${platform} ${scheme} live muted`, app.spanStyle("text:live-muted").color, seen(ink.muted));
      }
    });

  for (const scheme of SCHEMES)
    test(`starting in ${scheme} shows ${scheme} at the first frame`, async () => {
      const app = await harness("macos", scheme);
      expectShowing(app, scheme, `start ${scheme}`);
    });

  test("the fixed surfaces do not move when the appearance does, the adaptive ones do", async () => {
    const app = await harness("macos", "light");
    const fixedIds = ["c-glass-dark", "c-glass-light", "c-paper-light", "c-paper-dark"];
    const adaptiveIds = ["c-glass", "c-paper", "c-card"];
    const before = Object.fromEntries([...fixedIds, ...adaptiveIds].map((id) => [id, app.viewStyle(`id:${id}`)?.backgroundColor]));
    await app.setColorScheme("dark");
    for (const id of fixedIds) same(id, app.viewStyle(`id:${id}`)?.backgroundColor, before[id]);
    for (const id of adaptiveIds) differ(id, app.viewStyle(`id:${id}`)?.backgroundColor, before[id]);
  });
});

describe("the pages and the menu bar panel follow the system's appearance live", () => {
  const WIRE = { configured: true, account: "me@example.com", state: "connected", uploaded: 1024, downloaded: 4096, connectedAt: Date.now() - 60_000, revision: 3, reporting: false, diagnostics: false, error: null, hours: [], flows: [] };
  const modules = { "dingo-native": { "Dingo.request": () => ({ kind: "snapshot", snapshot: WIRE }) } };

  test("the phone: the page behind a card and the card change while the app is open", async () => {
    const app = await open("./App.tsx", { platform: "ios", width: 390, height: 844, locale: "en-US", colorScheme: "light", modules });
    await app.waitFor("id:connect-toggle");
    await app.keyboard.press("mod+3");
    await app.waitFor("id:mobile-settings");
    for (const scheme of ["light", "dark", "light"] as const) {
      await app.setColorScheme(scheme);
      same(scheme, app.viewStyle("id:mobile-settings")?.backgroundColor, seen(value(scheme, "background")));
      same(scheme, app.viewStyle("id:settings-service-card")?.backgroundColor, seen(value(scheme, "card")));
      same(scheme, app.spanStyle("text:Version").color, seen(value(scheme, "foreground")));
    }
  });

  test("the menu bar panel: its ink and its border change while the panel is open", async () => {
    const app = await open("./TrayHarness.tsx", { platform: "macos", width: 410, height: 540, locale: "en-US", colorScheme: "light", modules });
    await app.waitFor("id:icon");
    await app.press("id:icon");
    await app.waitFor("id:tray-panel");
    for (const scheme of ["light", "dark", "light"] as const) {
      await app.setColorScheme(scheme);
      same(scheme, app.spanStyle("text:Dingo >> nth=0").color, seen(value(scheme, "foreground")));
      same(scheme, JSON.stringify(app.viewStyle("id:tray-panel")?.borderColors), JSON.stringify(Array(4).fill(seen(value(scheme, "border")))));
    }
  });
});
