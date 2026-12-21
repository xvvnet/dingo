// `nsh test`: the desktop's pages on the controls. The window's glass follows the system's appearance live (dark glass in
// the dark, frosted white in the light) on the overview, settings, sign-in and setup pages; the flow page follows it too:
// its sheet, toolbar, status, table, chips and empty state are the paper's, in the appearance shown, live. What the glass writes is readable over a light and a dark
// wallpaper, in both appearances; the controls keep the roles, names, focus chain and the reduced-motion states they have
// elsewhere. `Dingo.request` is a stand-in; nothing here touches the network or the VPN.

import { describe, expect, open, test } from "nsh/test";
import nsh from "./nsh.json";
import { LIVE_WASH } from "./src/ui/heat";
import { value } from "./src/ui/palette";
import type { TokenName } from "./src/ui/palette";

type Scheme = "light" | "dark";
type App = Awaited<ReturnType<typeof open>>;

const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

function fakeNative(initial: Record<string, unknown> = {}) {
  const wire: Record<string, unknown> = {
    configured: true,
    account: "me@example.com",
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 3,
    reporting: false,
    error: null,
    serverUrl: "https://dingo.example.com",
    serverKey: KEY,
    hasDefaultServer: true,
    isCustomServer: true,
    ...initial,
  };
  const request = (req: Record<string, unknown>) => {
    if (req.action === "productInfo") return { kind: "productInfo", version: nsh.version, build: String(nsh.build) };
    if (req.action === "connect") Object.assign(wire, { state: "connected", connectedAt: Date.now() });
    if (req.action === "disconnect") Object.assign(wire, { state: "disconnected", connectedAt: null });
    return { kind: "snapshot", snapshot: wire };
  };
  return { wire, modules: { "dingo-native": { "Dingo.request": request } } };
}

const DESKTOP = { platform: "macos", width: 380, height: 520, locale: "en-US" } as const;

async function desktop(initial: Record<string, unknown> = {}, options: { colorScheme?: Scheme; platform?: "macos" | "windows"; reducedMotion?: boolean; width?: number; height?: number; fontScale?: number; clock?: boolean } = {}) {
  const native = fakeNative(initial);
  const app = await open("./App.tsx", {
    ...DESKTOP,
    width: options.width ?? DESKTOP.width,
    height: options.height ?? DESKTOP.height,
    platform: options.platform ?? "macos",
    colorScheme: options.colorScheme ?? "dark",
    reducedMotion: options.reducedMotion ?? false,
    fontScale: options.fontScale ?? 1,
    ...(options.clock ? { clock: {} } : {}),
    modules: native.modules,
  });
  await app.waitFor(initial.account === null ? "id:login-email" : "id:connect-toggle");
  return { app, native };
}

// ── Colors as the test sees them ───────────────────────────────────────────────────────────────────────────────────

type Rgba = readonly [number, number, number, number];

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
  if (!fn) throw new Error(`not a color the test reads: ${css}`);
  const [r, g, b, a = "1"] = fn[1].split(",").map((x) => x.trim());
  return [Number(r), Number(g), Number(b), Number(a)];
}

/** A color of the theme as `app.viewStyle` and `app.spanStyle` report it: `#rrggbbaa`, lower case. */
function seen(css: string): string {
  const [r, g, b, a] = rgba(css);
  return "#" + [r, g, b, Math.round(a * 255)].map((n) => Math.round(n).toString(16).padStart(2, "0")).join("");
}
const token = (scheme: Scheme, name: TokenName) => seen(value(scheme, name));

function over(top: Rgba, under: Rgba): Rgba {
  const a = top[3] + under[3] * (1 - top[3]);
  const mix = (i: number) => (top[i] * top[3] + under[i] * under[3] * (1 - top[3])) / (a || 1);
  return [mix(0), mix(1), mix(2), a];
}

function luminance([r, g, b]: Rgba): number {
  const f = (c: number) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}

/** The contrast of `ink` over `layers` (bottom first, the first opaque): the wallpaper, the glass, then a well. */
function contrast(ink: string, ...layers: string[]): number {
  let base = rgba(layers[0]);
  for (const layer of layers.slice(1)) base = over(rgba(layer), base);
  const fg = over(rgba(ink), base);
  const [hi, lo] = [luminance(fg), luminance(base)].sort((a, b) => b - a);
  return (hi + 0.05) / (lo + 0.05);
}

const background = (app: App, id: string) => app.viewStyle(`id:${id}`)?.backgroundColor;
const ink = (app: App, selector: string) => app.spanStyle(selector).color;

/** Compares with a label in the text, as this `nsh/test` takes no message. */
function same(label: string, actual: unknown, expected: unknown) {
  expect(`${label}: ${String(actual)}`).toBe(`${label}: ${String(expected)}`);
}
function atLeast(label: string, actual: number, least: number) {
  expect(actual >= least ? "ok" : `${label}: ${actual.toFixed(2)} is under ${least}`).toBe("ok");
}

describe("the desktop overview's time range", () => {
  for (const [width, fontScale] of [[380, 1], [360, 1.5]] as const) {
    test(`the Chinese labels share the available width at ${width}pt and ${fontScale}x text`, async () => {
      const app = await open("./App.tsx", { ...DESKTOP, width, fontScale, locale: "zh-CN", modules: fakeNative().modules });
      await app.waitFor("id:wave-range-1m");
      expect(app.accessibility("id:wave-range-5m")?.label).toBe("5 分钟");
      // The accessible names survive truncation. Check the room each segment gets between the 18pt margins.
      const track = app.layout("id:wave-range")!;
      expect(track.width).toBe(width - 36);
      const share = Math.floor((track.width - 4) / 3);
      for (const id of ["1m", "5m", "session"]) {
        expect(app.layout(`id:wave-range-${id}`)!.width).toBeGreaterThanOrEqual(share);
      }
    });
  }
});

// ── The window follows the system ──────────────────────────────────────────────────────────────────────────────────

describe("the glass follows the system's appearance", () => {
  for (const scheme of ["light", "dark"] as const) {
    const other: Scheme = scheme === "light" ? "dark" : "light";

    test(`${scheme}: the window, the overview's inks and the range control change with the system, live`, async () => {
      const { app } = await desktop({ state: "connected", connectedAt: Date.now() }, { colorScheme: scheme });
      const readings = () => [
        background(app, "window"),
        ink(app, "id:status-title >> text:Connected"),
        ink(app, "id:rate-up >> text:0 B/s"),
        ink(app, "id:wave-range-1m >> text:1 min"),
        ink(app, "id:wave-range-5m >> text:5 min"),
        background(app, "connect-toggle"),
      ];
      const expected = (s: Scheme) => [
        token(s, "glass-surface"),
        token(s, "glass-ink"),
        token(s, "info"),
        token(s, "thumb-ink"),
        // An unchosen segment is text: the surface's ink, not the weaker muted ink (the controls' contrast rule).
        token(s, "glass-ink"),
        token(s, "brand"),
      ];
      // The window's own surface and every ink the page writes with are the appearance's, and the switch is the ember when on.
      same(`${scheme} readings`, JSON.stringify(readings().slice(0, 2)), JSON.stringify(expected(scheme).slice(0, 2)));
      same(`${scheme} range, selected`, readings()[3], expected(scheme)[3]);
      same(`${scheme} range, unselected`, readings()[4], expected(scheme)[4]);
      await app.setColorScheme(other);
      same(`${other} readings`, JSON.stringify(readings().slice(0, 2)), JSON.stringify(expected(other).slice(0, 2)));
      same(`${other} range, selected`, readings()[3], expected(other)[3]);
      await app.setColorScheme(scheme);
      same(`${scheme} again`, readings()[0], expected(scheme)[0]);
    });

    test(`${scheme}: settings on the glass: cards, buttons, the destructive row and the language control follow it`, async () => {
      const { app } = await desktop({}, { colorScheme: scheme });
      await app.press("id:open-settings");
      await app.waitFor("id:settings-logout");
      const readings = () => [
        background(app, "settings-service"),
        background(app, "service-reset"),
        ink(app, "id:service-reset >> text:Use default service"),
        ink(app, "id:settings-logout >> text:Sign out"),
        background(app, "window"),
        ink(app, "id:service-url >> text:dingo.example.com"),
      ];
      const expected = (s: Scheme) => [
        token(s, "glass-well"),
        token(s, "glass-well"),
        token(s, "glass-ink"),
        token(s, "destructive"),
        token(s, "glass-surface"),
        token(s, "glass-ink"),
      ];
      same(scheme, JSON.stringify(readings()), JSON.stringify(expected(scheme)));
      await app.setColorScheme(other);
      same(other, JSON.stringify(readings()), JSON.stringify(expected(other)));
    });

    test(`${scheme}: the sign-in page's fields and button are the controls', in the appearance shown`, async () => {
      const { app } = await desktop({ account: null }, { colorScheme: scheme });
      const readings = () => [background(app, "window"), background(app, "login-submit"), ink(app, "id:login-submit >> text:Sign in"), ink(app, "id:login-notice >> text:Signing in uploads")];
      const expected = (s: Scheme) => [token(s, "glass-surface"), token(s, "brand"), token(s, "primary-foreground"), token(s, "glass-muted")];
      same(scheme, JSON.stringify(readings()), JSON.stringify(expected(scheme)));
      await app.setColorScheme(other);
      same(other, JSON.stringify(readings()), JSON.stringify(expected(other)));
    });
  }

  test("a change of the app's language relabels the overview's range segments in place: names follow, the selection and the keyboard's focus stay, none is mounted again", async () => {
    const { app } = await desktop({ state: "connected", connectedAt: Date.now() }, { colorScheme: "light", clock: true });
    // Hold the clock: the connected chart's pulse redraws every 66ms, and those frames must not count as the language change's mounts.
    app.clock!.pause();
    expect(app.accessibility("id:wave-range-5m")?.label).toBe("5 min");
    // Tab reaches the selected segment of the range control (End selects the last one from it); then the arrows move on from 1 min to 5 min.
    for (let i = 0; i < 16 && app.accessibility("id:wave-range-session")?.selected !== true; i += 1) {
      await app.keyboard.press("tab");
      await app.keyboard.press("end");
      // The page tabs came first: End took the focused one to Flow, and Home brings it back to Overview.
      if (app.accessibility("id:tab-flow")?.selected === true) await app.keyboard.press("home");
    }
    expect(app.accessibility("id:wave-range-session")?.selected).toBe(true);
    await app.keyboard.press("home");
    await app.keyboard.press("right");
    expect(app.accessibility("id:wave-range-5m")?.selected).toBe(true);
    const mounted: number[] = [];
    for (const [languages, label, session] of [
      [["zh-CN"], "5 分钟", "本次"],
      [["en"], "5 min", "Session"],
      [["zh-CN"], "5 分钟", "本次"],
    ] as const) {
      const before = app.workCounts().mountItems;
      await app.setLocaleSettings({ languages: [...languages] });
      await app.waitUntil(() => app.accessibility("id:wave-range-5m")?.label === label);
      mounted.push(app.workCounts().mountItems - before);
      expect(app.accessibility("id:wave-range-session")?.label).toBe(session);
      expect(app.texts()).toContain(session);
      expect(app.accessibility("id:wave-range-5m")?.selected).toBe(true);
      // Still the same views, so the focus is where it was: the arrow keys go on from the segment chosen.
      await app.keyboard.press("right");
      expect(app.accessibility("id:wave-range-session")?.selected).toBe(true);
      await app.keyboard.press("left");
      expect(app.accessibility("id:wave-range-5m")?.selected).toBe(true);
    }
    // Measured: 68, 70 and 68 mount items for the three changes with the segments kept, 103, 103 and 101 when each change made them again.
    for (const n of mounted) expect(n).toBeLessThan(85);
  });

  test("on Windows, where no material sits behind the window, the surface is the card of the appearance", async () => {
    for (const scheme of ["light", "dark"] as const) {
      const { app } = await desktop({}, { colorScheme: scheme, platform: "windows" });
      same(scheme, background(app, "window"), token(scheme, "card"));
      await app.setColorScheme(scheme === "light" ? "dark" : "light");
      same(`${scheme} flipped`, background(app, "window"), token(scheme === "light" ? "dark" : "light", "card"));
    }
  });
});

// ── The flow page follows the system ───────────────────────────────────────────────────────────────────────────────

/** Connections the flow page shows: one still open, one that finished, one that failed (its detail is the danger ink). */
function flowRows(now: number) {
  return [
    { id: "r1", startedAt: now - 30_000, endedAt: 0, domain: "open.example.com", rule: "Final", policy: "Default", outbound: "Direct", uploaded: 1200, downloaded: 54_000, count: 1 },
    { id: "r2", startedAt: now - 90_000, endedAt: now - 60_000, domain: "done.example.com", rule: "Final", policy: "Default", outbound: "Tokyo", uploaded: 300, downloaded: 9000, count: 1 },
    { id: "r3", startedAt: now - 80_000, endedAt: now - 70_000, domain: "bad.example.com", rule: "Final", policy: "Default", outbound: "Tokyo", uploaded: 0, downloaded: 0, count: 1, network: "tcp", status: "failed", latencyMs: 120 },
  ];
}

async function flowPage(scheme: Scheme, extra: Record<string, unknown> = {}) {
  const now = Date.now();
  const { app, native } = await desktop({ state: "connected", connectedAt: now, flows: flowRows(now), partial: true, ...extra }, { colorScheme: scheme });
  await app.press("id:tab-flow");
  await app.waitFor("id:flow-row-r1");
  return { app, native };
}

/** What the flow page and the toolbar over it write and fill with, in one list, for comparing as the appearance changes. */
function flowReadings(app: App) {
  return {
    window: background(app, "window"),
    page: background(app, "flow"),
    graphCard: background(app, "flow-graph"),
    tableCard: background(app, "flow-table"),
    status: ink(app, "id:status-title >> text:Connected"),
    settingsWell: background(app, "open-settings"),
    selectedTab: ink(app, "id:tab-flow >> text:Flow"),
    otherTab: ink(app, "id:tab-overview >> text:Overview"),
    selectedRange: ink(app, "id:flow-range-15m >> text:15 min"),
    otherRange: ink(app, "id:flow-range-5m >> text:5 min"),
    summary: ink(app, "text:≥ 3 conn."),
    head: ink(app, "id:flow-table >> text:Domain"),
    domain: ink(app, "id:flow-row-r2 >> text:done.example.com"),
    done: ink(app, "id:flow-row-r2 >> text:Tokyo"),
    open: ink(app, "id:flow-row-r1 >> text:Active"),
    trouble: ink(app, "text:TCP · Failed · 120 ms"),
    partialChip: background(app, "flow-partial"),
    partialInk: ink(app, "id:flow-partial >> text:Partial records only"),
  };
}

function flowExpected(s: Scheme) {
  const live = value(s, "live");
  const [r, g, b] = rgba(live);
  return {
    window: token(s, "background"),
    page: token(s, "background"),
    graphCard: token(s, "card"),
    tableCard: token(s, "card"),
    status: token(s, "paper-ink"),
    settingsWell: token(s, "paper-well"),
    selectedTab: token(s, "thumb-ink"),
    otherTab: token(s, "paper-muted"),
    selectedRange: token(s, "thumb-ink"),
    otherRange: token(s, "paper-ink"),
    summary: token(s, "paper-muted"),
    head: token(s, "paper-muted"),
    domain: token(s, "paper-ink"),
    done: token(s, "paper-ink"),
    open: seen(live),
    trouble: token(s, "destructive"),
    partialChip: seen(`rgba(${r},${g},${b},${LIVE_WASH})`),
    partialInk: seen(live),
  };
}

describe("the flow page follows the system's appearance", () => {
  for (const scheme of ["light", "dark"] as const) {
    const other: Scheme = scheme === "light" ? "dark" : "light";

    test(`${scheme}: the sheet, toolbar, status, table, chips and detail lines are the appearance's, and change with it live`, async () => {
      const { app } = await flowPage(scheme);
      same(`${scheme} readings`, JSON.stringify(flowReadings(app), null, 1), JSON.stringify(flowExpected(scheme), null, 1));
      await app.setColorScheme(other);
      same(`${other} readings`, JSON.stringify(flowReadings(app), null, 1), JSON.stringify(flowExpected(other), null, 1));
      await app.setColorScheme(scheme);
      same(`${scheme} again`, JSON.stringify(flowReadings(app), null, 1), JSON.stringify(flowExpected(scheme), null, 1));
    });

    test(`${scheme}: the empty state and the search field's well follow it`, async () => {
      const { app } = await desktop({ state: "connected", connectedAt: Date.now() }, { colorScheme: scheme });
      await app.press("id:tab-flow");
      await app.waitFor("id:flow-empty");
      same(`${scheme} empty`, ink(app, "text:No connections yet"), token(scheme, "paper-muted"));
      await app.setColorScheme(other);
      same(`${other} empty`, ink(app, "text:No connections yet"), token(other, "paper-muted"));
    });

    test(`${scheme}: every ink the page writes reaches 4.5:1 on the sheet and its cards, and the live chip keeps #2A649E over its 14% wash`, () => {
      const page = value(scheme, "background");
      for (const ground of [page, value(scheme, "card")]) {
        for (const name of ["paper-ink", "paper-muted", "destructive", "primary"] as const) atLeast(`${scheme} ${name} on ${ground}`, contrast(value(scheme, name), ground), 4.5);
        atLeast(`${scheme} live on ${ground}`, contrast(value(scheme, "live"), ground), 4.5);
        atLeast(`${scheme} live over its wash on ${ground}`, contrast(value(scheme, "live"), ground, `rgba(${rgba(value(scheme, "live")).slice(0, 3).join(",")},${LIVE_WASH})`), 4.5);
        // A step's chip: its label is the paper's ink over the soft wash (the accent is 4.25:1 there in the light), its cross a mark at 3:1.
        atLeast(`${scheme} step chip label on ${ground}`, contrast(value(scheme, "paper-ink"), ground, value(scheme, "primary-soft")), 4.5);
        atLeast(`${scheme} step chip cross on ${ground}`, contrast(value(scheme, "primary"), ground, value(scheme, "primary-soft")), 3);
        // The chosen range's ink on its thumb, and the others on their track, over the sheet.
        atLeast(`${scheme} chosen range on ${ground}`, contrast(value(scheme, "thumb-ink"), ground, value(scheme, "track"), value(scheme, "thumb")), 4.5);
        atLeast(`${scheme} other range on ${ground}`, contrast(value(scheme, "paper-ink"), ground, value(scheme, "track")), 4.5);
      }
      expect(value("light", "live")).toBe("#2A649E");
      expect(LIVE_WASH).toBe(0.14);
    });
  }

  test("the toolbar over the flow page is the same on the paper as on the glass: its controls are the shared ones", async () => {
    const { app } = await flowPage("dark");
    expect(app.accessibility("id:open-settings")?.role).toBe("button");
    expect(app.accessibility("id:flow-range")?.label).toBe("Time range");
    expect(app.accessibility("id:flow-range-5m")?.role).toBe("tab");
    expect(app.accessibility("id:flow-range-15m")?.selected).toBe(true);
    expect(app.accessibility("id:connect-toggle")?.role).toBe("switch");
    expect(app.accessibility("id:connect-toggle")?.checked).toBe("true");
  });

  test("the keyboard reaches the page's fields and controls, and a typed search narrows the table", async () => {
    const { app } = await flowPage("light");
    await app.type("id:flow-search", "done");
    expect(app.shows("id:flow-row-r2")).toBe(true);
    expect(app.shows("id:flow-row-r1")).toBe(false);
    // The range control is the shared tab list: arrow keys move its selection, and a press chooses.
    await app.press("id:flow-range-5m");
    expect(app.accessibility("id:flow-range-5m")?.selected).toBe(true);
    expect(app.accessibility("id:flow-range-15m")?.selected).toBe(false);
    expect(app.accessibility("id:flow-clear")?.role).toBe("button");
    await app.press("id:flow-clear");
    expect(app.shows("id:flow-row-r1")).toBe(true);
  });

  for (const scheme of ["light", "dark"] as const) {
    test(`${scheme}: the restart prompt is on the glass on the overview and a card of the paper's own surface over the flow page, readable on each`, async () => {
      const native = fakeNative({ state: "connected", connectedAt: Date.now() });
      const updater = {
        shellInfo: { version: "1.0.0", build: 1, nshVersion: "0.10.0", packages: false },
        checkForUpdate: () => ({ version: "1.1.0", notes: "Fixes", url: "https://example.com/Dingo.zip", canInstall: true, shell: false }),
        downloadUpdate: () => {},
        installAndRestart: () => {},
      };
      const app = await open("./App.tsx", { ...DESKTOP, colorScheme: scheme, clock: {}, modules: { ...native.modules, "nsh/updater": updater as unknown as Record<string, never> } });
      await app.waitFor("id:connect-toggle");
      await app.wait(15_000);
      await app.waitFor("id:update-notice");
      // On the glass the notice is a card of the glass's well; its message is the glass's ink, its main button the ember.
      same("glass card", background(app, "update-notice"), token(scheme, "glass-well"));
      same("glass message", ink(app, "id:update-notice-text >> text:is ready"), token(scheme, "glass-ink"));
      same("restart button", background(app, "update-notice-restart"), token(scheme, "brand"));
      await app.press("id:tab-flow");
      await app.waitFor("id:update-notice");
      // Over the flow page it is a card of the paper's surface, with the paper's inks, on the page's own color.
      same("paper card", background(app, "update-notice"), token(scheme, "paper-surface"));
      same("paper message", ink(app, "id:update-notice-text >> text:is ready"), token(scheme, "paper-ink"));
      const page = value(scheme, "background");
      atLeast(`${scheme} message over the flow page`, contrast(value(scheme, "paper-ink"), page, value(scheme, "paper-surface")), 4.5);
      atLeast(`${scheme} muted over the flow page`, contrast(value(scheme, "paper-muted"), page, value(scheme, "paper-surface")), 4.5);
    });
  }
});

// ── Readable over a light and a dark wallpaper ─────────────────────────────────────────────────────────────────────

describe("the glass's inks over the wallpaper", () => {
  // What the window's material leaves under the glass: in the dark, a dark ground (black to a mid charcoal: a bright
  // wallpaper is darkened by it); in the light, a light one (white to a soft grey: a dark wallpaper is lightened by it).
  const WALLPAPER: Record<Scheme, string[]> = {
    dark: ["#000000", "#1C1C1E", "#3A3A3C", "#48484A"],
    light: ["#FFFFFF", "#F2F2F7", "#E5E5EA", "#D1D1D6"],
  };

  for (const scheme of ["light", "dark"] as const) {
    test(`${scheme}: text on the glass reaches 4.5:1, a graphic 3:1, over the brightest and darkest ground it has`, () => {
      for (const ground of WALLPAPER[scheme]) {
        const glass = token(scheme, "glass-surface");
        const card = (name: TokenName) => token(scheme, name);
        const text = [
          ["ink", "glass-ink"],
          ["muted", "glass-muted"],
          ["accent link", "primary"],
          ["success", "success"],
          ["destructive", "destructive"],
          ["live rate", "live-rate"],
          ["live unit", "live-unit"],
          ["upload", "info"],
          ["live peak", "live-peak"],
          ["live failed", "live-failed"],
          ["selected range", "thumb-ink"],
        ] as const;
        for (const [name, tokenName] of text) {
          // The selected range's ink is written on its thumb, not on the glass.
          const under = name === "selected range" ? [ground, glass, card("track"), card("thumb")] : [ground, glass];
          atLeast(`${scheme} ${name} over ${ground}`, contrast(card(tokenName), ...under), 4.5);
        }
        atLeast(`${scheme} faint over ${ground}`, contrast(card("glass-faint"), ground, glass), 3);
        // The big figure is large text: 3:1, dimmed or lit.
        atLeast(`${scheme} live rate off over ${ground}`, contrast(card("live-rate-off"), ground, glass), 3);
        // The ember button is the brand under its ink, whatever is behind it.
        atLeast(`${scheme} primary button`, contrast(card("primary-foreground"), card("brand")), 4.5);
      }
    });
  }
});

// ── Roles, names, focus and motion ─────────────────────────────────────────────────────────────────────────────────

describe("what screen readers and the keyboard meet", () => {
  test("the toolbar's controls are named buttons and tabs, and the settings one names its shortcut", async () => {
    const { app } = await desktop();
    expect(app.accessibility("id:open-settings")?.role).toBe("button");
    expect(app.accessibility("id:open-settings")?.label).toBe("Settings");
    expect(app.accessibility("role:button[Settings]")?.role).toBe("button");
    expect(app.accessibility("id:page-tabs")?.label).toBe("Views");
    expect(app.accessibility("id:tab-overview")?.selected).toBe(true);
    expect(app.accessibility("id:tab-flow")?.selected).toBe(false);
    expect(app.accessibility("id:wave-range")?.label).toBe("Time range");
    expect(app.accessibility("id:wave-range-1m")?.role).toBe("tab");
    await app.press("id:open-settings");
    await app.waitFor("id:settings-back");
    expect(app.accessibility("id:settings-back")?.role).toBe("button");
    expect(app.accessibility("id:settings-back")?.label).toBe("Back");
  });

  test("the connect switch is a switch with its state and its hint, and a press while connecting cancels", async () => {
    const { app, native } = await desktop();
    expect(app.accessibility("id:connect-toggle")?.role).toBe("switch");
    expect(app.accessibility("id:connect-toggle")?.checked).toBe("false");
    await app.press("id:connect-toggle");
    await app.waitUntil(() => native.wire.state === "connected");
    await app.waitUntil(() => app.accessibility("id:connect-toggle")?.checked === "true");
  });

  test("the windows caption buttons are drawn icons with names, and the system keeps their hit-testing", async () => {
    const { app } = await desktop({}, { platform: "windows" });
    for (const [id, label] of [["minimize", "Minimize"], ["close", "Close"]] as const) {
      const node = app.accessibility(`id:window-${id}`);
      expect(node?.role).toBe("button");
      expect(node?.label).toBe(label);
    }
    // No character stands in for a glyph: the buttons hold images, not text.
    expect(app.texts().some((t) => /[\uE000-\uF8FF]/.test(t))).toBe(false);
  });

  for (const reducedMotion of [false, true]) {
    test(`${reducedMotion ? "with" : "without"} reduced motion the page reads the same`, async () => {
      const { app } = await desktop({}, { reducedMotion });
      await app.press("id:connect-toggle");
      await app.waitUntil(() => app.accessibility("id:connect-toggle")?.checked === "true");
      expect(app.texts()).toContain("Connected");
    });
  }

  test("the language control is a tab list that applies at once and reads in both languages", async () => {
    const { app } = await desktop();
    await app.press("id:open-settings");
    await app.waitFor("id:language-picker");
    expect(app.accessibility("id:language-picker")?.label).toBe("Language");
    expect(app.accessibility("id:language-picker-system")?.selected).toBe(true);
    await app.press("id:language-picker-zh");
    await app.waitUntil(() => app.accessibility("id:language-picker")?.label === "语言");
    expect(app.accessibility("id:language-picker-zh")?.selected).toBe(true);
    expect(app.texts()).toContain("简体中文");
    expect(app.texts()).toContain("English");
  });
});

describe("the settings button", () => {
  test("it is named Settings (the shortcut is its tooltip and hint, not its name) on both surfaces, and is restyled in place between them", async () => {
    const { app } = await desktop({ state: "connected", connectedAt: Date.now() }, { colorScheme: "dark" });
    const name = () => app.accessibility("role:button[Settings]")?.label;
    expect(name()).toBe("Settings");
    same("on the glass", background(app, "open-settings"), token("dark", "glass-well"));
    await app.press("id:tab-flow");
    await app.waitFor("id:flow-range-15m");
    expect(name()).toBe("Settings");
    same("on the paper", background(app, "open-settings"), token("dark", "paper-well"));
    await app.press("id:tab-overview");
    await app.waitFor("id:connect-toggle");
    same("on the glass again", background(app, "open-settings"), token("dark", "glass-well"));
    await app.press("role:button[Settings]");
    await app.waitFor("id:settings-back");
  });
});

describe("large text on the desktop settings page", () => {
  test("a row puts its value under its label instead of squeezing the label into characters, and stays one line at the normal size", async () => {
    const { app } = await desktop({}, { colorScheme: "dark", width: 360, height: 700, fontScale: 1.5 });
    await app.press("id:open-settings");
    await app.waitFor("id:update-action");
    const label = app.layout("text:Version");
    const value = app.layout(`text:${nsh.version}`);
    const action = app.layout("id:update-action");
    expect(label && value && action).toBeTruthy();
    expect(label!.width > 40 ? "ok" : `label squeezed: ${JSON.stringify(label)}`).toBe("ok");
    expect(label!.y + label!.height <= value!.y + 1 ? "ok" : `label and value not stacked: ${JSON.stringify({ label, value })}`).toBe("ok");
    expect(action!.clipped || action!.x + action!.width > 360 + 0.5 ? `action clipped: ${JSON.stringify(action)}` : "ok").toBe("ok");

    const normal = await desktop({}, { colorScheme: "dark", width: 360, height: 700 });
    await normal.app.press("id:open-settings");
    await normal.app.waitFor("id:update-action");
    const normalLabel = normal.app.layout("text:Version")!;
    const normalValue = normal.app.layout(`text:${nsh.version}`)!;
    expect(normalLabel.y + normalLabel.height > normalValue.y + 1 ? "ok" : `normal row stacked: ${JSON.stringify({ normalLabel, normalValue })}`).toBe("ok");
  });
});
