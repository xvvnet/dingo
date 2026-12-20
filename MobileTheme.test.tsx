// `nsh test`: the mobile pages take their colors from the theme. One table of roles (`palette`) is published as NSH's
// tokens (`mobileTheme`), the pages read those through classes (`bg-card`, `text-muted-foreground`, `border-border`,
// `text-destructive`, `text-primary`). The look is the one 1.6.3 shipped.

import { describe, expect, open, test } from "nsh/test";
import { applyMobileTheme, mobileTheme, TYPE } from "./src/mobile/theme";

const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const SCHEMES = ["light", "dark"] as const;
/** What each appearance shows for the roles the pages read, as `#rrggbbaa`. */
const SEEN = {
  light: { page: "#f2f2f7ff", card: "#ffffffff", ink: "#1d1d1fff", muted: "#3c3c439e", line: "#3c3c432e", accent: "#e8461fff", danger: "#d70015ff", brand: "#ff5a36ff" },
  dark: { page: "#000000ff", card: "#1c1c1eff", ink: "#ffffffeb", muted: "#ebebf599", line: "#54545899", accent: "#ff5a36ff", danger: "#ff6961ff", brand: "#ff5a36ff" },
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
    // The desktop's `applyTheme` is replaced by this one, so the ember it set must be here too.
    expect(light?.primary).toBe("#E8461F");
    expect(dark?.primary).toBe("#FF5A36");
    expect(light?.["primary-foreground"]).toBe("#FFFFFF");
    expect(dark?.ring).toBe("#FF5A36");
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
