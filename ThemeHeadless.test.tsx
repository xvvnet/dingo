// Headless-only scenarios for the unified theme. Synthetic `ios`/`android` platforms and fake native `modules` are
// rejected by `nsh test --target macos` (`ERR_NSH_TEST_UNSUPPORTED`), so they live here while the same assertions run
// headless (`nsh test ThemeHeadless.test.tsx` or `nsh test .`). The native-compatible theme tests are in Theme.test.tsx.

import { describe, expect, open, test } from "nsh/test";
import { value } from "./src/ui/palette";
import type { Scheme, TokenName } from "./src/ui/palette";
import { LIVE_DARK, LIVE_LIGHT } from "./src/mobile/theme";

const HARNESS = "./src/ui/ThemeHarness.tsx";
const PLATFORMS = ["ios", "android"] as const;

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

/** `expect` with a label: this version of `nsh/test` takes no message, so the label travels in the compared text. */
function same(label: string, actual: unknown, expected: unknown) {
  expect(`${label}: ${String(actual)}`).toBe(`${label}: ${String(expected)}`);
}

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
  return open(HARNESS, { platform, width: 390, height: 960, locale: "en-US", colorScheme });
}

/** Every swatch shows the declared value of the appearance now shown. */
function expectShowing(app: Awaited<ReturnType<typeof harness>>, scheme: Scheme, where: string) {
  same(`${where} page`, app.viewStyle("id:root")?.backgroundColor, seen(value(scheme, "background")));
  for (const [id, name] of Object.entries(BACKGROUNDS)) same(`${where} ${id}`, app.viewStyle(`id:${id}`)?.backgroundColor, seen(value(scheme, name)));
  for (const [label, name] of Object.entries(INKS)) same(`${where} ${label}`, app.spanStyle(`text:${label}`).color, seen(value(scheme, name)));
}

describe("headless-only: synthetic phone platforms and native modules", () => {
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
