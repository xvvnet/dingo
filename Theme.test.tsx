// `nsh test` for the unified theme: `src/ui/theme.json` is the one declaration (`nsh.json`'s `"theme"`), NSH publishes
// it as classes and typed tokens, `ui/palette` and `ui/tokens` read the same file, and the system's appearance reaches
// every one of them live: on the phone, the desktop window and the menu bar panel.

import { describe, expect, open, test } from "nsh/test";
import nsh from "./nsh.json";
import theme from "./src/ui/theme.json";
import { COLD, EMBER, GLASS, GLASS_LIGHT, length, PAPER, PAPER_DARK, SERIES, STATUS, SURFACES, value, values } from "./src/ui/palette";
import type { Scheme, TokenName } from "./src/ui/palette";
import { COLUMN_MAX, concentric, FONT_SIZE, HAIRLINE, RADIUS, SPACE, THEME, TOUCH, TRACK_PADDING } from "./src/ui/tokens";
import { applyTheme } from "./src/ui/theme";
import { applyMobileTheme, mobileTheme, palette as mobilePalette, TYPE } from "./src/mobile/theme";
import { seriesInk } from "./src/ui/heat";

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

/** The WCAG contrast ratio of ink over a surface, both laid over `backdrop` (an opaque color). */
function contrast(ink: string, surface: string, backdrop: string): number {
  const base = over(rgba(surface), rgba(backdrop));
  const fg = over(rgba(ink), base);
  const lum = ([r, g, b]: Rgba) => {
    const f = (c: number) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const [hi, lo] = [lum(fg), lum(base)].sort((a, b) => b - a);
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
    expect(GLASS).toEqual({
      surface: "rgba(30,27,31,0.74)",
      ink: "rgba(255,255,255,0.92)",
      muted: "rgba(235,235,245,0.56)",
      faint: "rgba(235,235,245,0.34)",
      line: "rgba(255,255,255,0.10)",
      well: "rgba(255,255,255,0.07)",
    });
    expect(PAPER.surface).toBe("rgba(251,250,248,0.97)");
    expect(PAPER.ink).toBe("#1d1d1f");
    expect(PAPER.muted).toBe("rgba(60,60,67,0.62)");
    expect(PAPER.line).toBe("rgba(0,0,0,0.09)");
    expect(SERIES.down).toEqual({ light: "#E8461F", dark: "#FF8A3D" });
    expect(SERIES.up).toEqual({ light: "#0A6FD6", dark: "#8FDCFF" });
    expect(SERIES.live).toEqual({ light: "#2F6DA8", dark: "#8FDCFF" });
    expect(seriesInk(true).up).toBe(COLD);
  });

  test("the phone's roles are the ones 1.6.6 shipped, in both appearances", () => {
    expect(mobileTheme.cssVars.light).toMatchObject({ background: "#F2F2F7", card: "#FFFFFF", foreground: "#1D1D1F", primary: "#E8461F", destructive: "#D70015", ring: "#FF5A36" });
    expect(mobileTheme.cssVars.dark).toMatchObject({ background: "#000000", card: "#1C1C1E", foreground: "rgba(255,255,255,0.92)", primary: "#FF5A36", destructive: "#FF6961", ring: "#FF5A36" });
    expect(STATUS.success).toEqual({ light: "#248A3D", dark: "#30D158" });
    expect(STATUS.danger).toEqual({ light: "#D70015", dark: "#FF6961" });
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

  test("ink reads on its surface: 4.5 for the ink, 3 for the quieter ink, over the backdrop it sits on", () => {
    const backdrop = { "glass-dark": "#000000", "glass-light": "#FFFFFF", "paper-light": "#F2F2F7", "paper-dark": "#000000" } as const;
    for (const family of FAMILIES) {
      const v = (part: (typeof PARTS)[number]) => value("light", `${family}-${part}`);
      atLeast(`${family} ink`, contrast(v("ink"), v("surface"), backdrop[family]), 4.5);
      atLeast(`${family} muted`, contrast(v("muted"), v("surface"), backdrop[family]), 3);
    }
    for (const scheme of SCHEMES) {
      const v = (name: TokenName) => value(scheme, name);
      atLeast(`${scheme} text on card`, contrast(v("foreground"), v("card"), v("background")), 4.5);
      atLeast(`${scheme} text on page`, contrast(v("foreground"), v("background"), v("background")), 4.5);
      atLeast(`${scheme} muted on card`, contrast(v("muted-foreground"), v("card"), v("background")), 3);
      atLeast(`${scheme} destructive on card`, contrast(v("destructive"), v("card"), v("background")), 3);
      atLeast(`${scheme} on the accent`, contrast(v("primary-foreground"), v("primary"), v("background")), 3);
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

  test("the type roles name the sizes the mobile classes carry, and a touch target is at least the system's 44", () => {
    expect(TYPE.caption).toContain(`text-[${FONT_SIZE.caption}px]`);
    expect(TYPE.footnote).toContain(`text-[${FONT_SIZE.footnote}px]`);
    expect(TYPE.value).toContain(`text-[${FONT_SIZE.value}px]`);
    expect(TYPE.body).toContain(`text-[${FONT_SIZE.body}px]`);
    expect(TYPE.headline).toContain(`text-[${FONT_SIZE.headline}px]`);
    expect(TYPE.notice).toContain(`text-[${FONT_SIZE.notice}px]`);
    expect(TOUCH).toEqual({ min: 44, button: 50, segment: 30 });
    expect(TOUCH.button).toBeGreaterThanOrEqual(TOUCH.min);
    expect(length("touch-min")).toBe(TOUCH.min);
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
  return open(HARNESS, { platform, width: platform === "ios" || platform === "android" ? 390 : 420, height: 900, locale: "en-US", colorScheme });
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
