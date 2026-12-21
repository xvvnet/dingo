// `nsh test`: the mobile pages take their colors from the theme. One table of roles (`palette`) is published as NSH's
// tokens (`mobileTheme`), the pages read those through classes (`bg-card`, `text-muted-foreground`, `border-border`,
// `text-destructive`, `text-primary`). The look is the one 1.6.3 shipped.

import { describe, expect, open, test } from "nsh/test";
import { applyMobileTheme, LIVE_DARK, mobileTheme, TYPE } from "./src/mobile/theme";
import { COLD, EMBER, GLASS } from "./src/ui/theme";
import { seriesInk } from "./src/ui/heat";

const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const SCHEMES = ["light", "dark"] as const;
/** What each appearance shows for the roles the pages read, as `#rrggbbaa`. */
const SEEN = {
  light: { page: "#f2f2f7ff", card: "#ffffffff", ink: "#1d1d1fff", muted: "#3c3c43c2", line: "#3c3c432e", accent: "#c7370fff", danger: "#c70013ff", brand: "#c7370fff" },
  dark: { page: "#000000ff", card: "#1c1c1eff", ink: "#ffffffeb", muted: "#ebebf599", line: "#54545899", accent: "#ff6b47ff", danger: "#ff6961ff", brand: "#ff5a36ff" },
} as const;

function modules() {
  const wire = {
    configured: true,
    account: "me@example.com",
    state: "connected",
    uploaded: 1024,
    downloaded: 4096,
    connectedAt: Date.now() - 60_000,
    revision: 3,
    error: null,
    serverUrl: "https://dingo.example.com",
    serverKey: KEY,
    hasDefaultServer: true,
    isCustomServer: true,
    flows: [],
    hours: [],
  };
  return { "dingo-native": { "Dingo.request": () => ({ kind: "snapshot", snapshot: wire }) } };
}

async function settings(colorScheme: (typeof SCHEMES)[number]) {
  const app = await open("./App.tsx", { platform: "ios", width: 390, height: 844, locale: "en-US", colorScheme, modules: modules() });
  await app.waitFor("id:connect-toggle");
  await app.keyboard.press("mod+3");
  await app.waitFor("id:mobile-settings");
  return app;
}

describe("the theme", () => {
  test("it is published for both appearances from the one table of roles, and carries the ember NSH's own controls follow", () => {
    const { light, dark } = mobileTheme.cssVars;
    expect(light?.card).toBe("#FFFFFF");
    expect(dark?.card).toBe("#1C1C1E");
    expect(light?.background).toBe("#F2F2F7");
    expect(dark?.background).toBe("#000000");
    // Mobile installs its own brand colors before the first frame: the accent is 4.5:1 as text and under its label.
    expect(light?.primary).toBe("#C7370F");
    expect(dark?.primary).toBe("#FF6B47");
    expect(light?.["primary-foreground"]).toBe("#FFFFFF");
    expect(dark?.["primary-foreground"]).toBe("#1D1D1F");
    expect(dark?.ring).toBe("var(--brand-deep)");
    for (const vars of [light, dark]) for (const name of ["foreground", "card-foreground", "muted-foreground", "border", "destructive"]) expect(vars?.[name]).toBeTruthy();
  });

  test("applying it twice is applying it once", () => {
    expect(() => {
      applyMobileTheme();
      applyMobileTheme();
    }).not.toThrow();
  });

  test("type is named by role, in the system's sizes", () => {
    expect(TYPE.caption).toBe("text-[13px]");
    expect(TYPE.body).toBe("text-[16px]");
    expect(TYPE.headline).toBe("text-[17px]");
  });
});

describe("the pages read the theme", () => {
  for (const scheme of SCHEMES)
    test(`${scheme}: cards, rows, states and the account's mark are the theme's colors`, async () => {
      const app = await settings(scheme);
      const seen = SEEN[scheme];
      expect(app.viewStyle("id:mobile-settings")?.backgroundColor).toBe(seen.page);
      expect(app.viewStyle("id:settings-service-card")?.backgroundColor).toBe(seen.card);
      // Text: the label in the ink, the value in the muted ink; a state in its color.
      expect(app.spanStyle("text:Version").color).toBe(seen.ink);
      expect(app.spanStyle("text:Change service").color).toBe(seen.accent);
      expect(app.spanStyle("text:Sign out").color).toBe(seen.danger);
    });

  test("a notice is a card in the theme's colors, its mark the destructive one", async () => {
    for (const scheme of SCHEMES) {
      const wire = { configured: false, account: null, state: "disconnected", uploaded: 0, downloaded: 0, revision: 0, error: "Could not sign in", hours: [], flows: [] };
      const app = await open("./App.tsx", { platform: "ios", width: 390, height: 844, locale: "en-US", colorScheme: scheme, modules: { "dingo-native": { "Dingo.request": () => ({ kind: "snapshot", snapshot: wire }) } } });
      await app.waitFor("id:notices");
      const seen = SEEN[scheme];
      expect(app.viewStyle("id:login-error")?.backgroundColor).toBe(seen.card);
      // Its hairline: the width is the page's, the color the theme's `border`.
      expect(app.viewStyle("id:login-error")?.borderColors).toEqual([seen.line, seen.line, seen.line, seen.line]);
      expect(app.spanStyle("text:!").color).toBe(seen.danger);
      expect(app.spanStyle("text:Could not sign in").color).toBe(seen.ink);
    }
  });
});

describe("the mobile theme stands on its own", () => {
  test("mobile focus rings and the dark live card use the shared brand colors", () => {
    expect(mobileTheme.cssVars.dark?.ring).toBe("var(--brand-deep)");
    expect(EMBER.deep).toBe("#FF5A36");
    expect(LIVE_DARK.ink).toBe(GLASS.ink);
    expect(LIVE_DARK.muted).toBe(GLASS.muted);
    expect(LIVE_DARK.up).toBe(COLD);
    expect(seriesInk(true).up).toBe(COLD);
  });
});

describe("the flow pages follow the appearance", () => {
  const HOURS = () => {
    const now = new Date();
    return [{ at: new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0).getTime(), uploaded: 2 * 1024 * 1024, downloaded: 3 * 1024 * 1024 }];
  };

  async function flow(colorScheme: (typeof SCHEMES)[number]) {
    const wire = { configured: true, account: "me@example.com", state: "connected", uploaded: 0, downloaded: 0, connectedAt: Date.now() - 60_000, revision: 3, error: null, serverUrl: "https://dingo.example.com", serverKey: KEY, hasDefaultServer: true, isCustomServer: true, flows: [], hours: HOURS() };
    const app = await open("./App.tsx", { platform: "ios", width: 390, height: 844, locale: "en-US", colorScheme, modules: { "dingo-native": { "Dingo.request": () => ({ kind: "snapshot", snapshot: wire }) } } });
    await app.waitFor("id:connect-toggle");
    await app.keyboard.press("mod+2");
    await app.waitFor("id:flow-week");
    return app;
  }

  test("the current hour's edge is the brand ember, and a day's bars are the series of the appearance shown", async () => {
    const now = new Date();
    const cell = `id:flow-cell-${(now.getDay() + 6) % 7}-${now.getHours()}`;
    const bars: Record<string, { down: string | null | undefined; up: string | null | undefined }> = {};
    for (const scheme of SCHEMES) {
      const app = await flow(scheme);
      expect(app.viewStyle(cell)?.borderColors).toEqual(Array(4).fill(SEEN[scheme].brand));
      await app.press("id:flow-view-month");
      const lead = (new Date(now.getFullYear(), now.getMonth(), 1).getDay() + 6) % 7;
      await app.press(`id:flow-day-${lead + now.getDate() - 1}`);
      await app.waitFor("id:day-hour-0");
      bars[scheme] = { down: app.viewStyle("id:day-hour-0-bar-down")?.backgroundColor, up: app.viewStyle("id:day-hour-0-bar-up")?.backgroundColor };
      const series = seriesInk(scheme === "dark");
      expect(bars[scheme].down).toBe(`${series.down.toLowerCase()}ff`);
      expect(bars[scheme].up).toBe(`${series.up.toLowerCase()}ff`);
    }
    expect(bars.light.up).not.toBe(bars.dark.up);
    expect(bars.light.down).not.toBe(bars.dark.down);
  });

  test("a day's number over the heat keeps its own ink in both appearances, and a quiet day takes the page's muted ink", async () => {
    const now = new Date();
    for (const scheme of SCHEMES) {
      const app = await flow(scheme);
      await app.press("id:flow-view-month");
      // The one day with traffic is the heat's peak: white on the ramp's deep end, whatever the appearance.
      const count = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate();
      const colorOf = (day: number) => {
        // The month's numbers come first on the page, so the day is the nth of those that hold its digits.
        const same = Array.from({ length: count }, (_, i) => i + 1).filter((d) => String(d).includes(String(day)));
        return app.spanStyle(`text:${day} >> nth=${same.indexOf(day)}`).color;
      };
      expect(colorOf(now.getDate())).toBe("#ffffffff");
      expect(colorOf(now.getDate() === 1 ? 2 : 1)).toBe(SEEN[scheme].muted);
    }
  });
});
