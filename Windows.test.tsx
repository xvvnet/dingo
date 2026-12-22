// `nsh test` for the Windows client's GUI, opened headless as Windows (`platform: "windows"`): the app's own
// caption buttons, closing to the tray, quitting (which disconnects first), the startup switches, and the
// tray's placement over a bottom taskbar, icons, tooltip and menu. `Dingo.request` is a stand-in that speaks
// typed snapshot props; `Tray.set` and the launch-at-login calls are recorded, never sent to the system.

import { describe, expect, open, test } from "nsh/test";
import { shortcutLabel } from "./src/platform";
import { PANEL_HEIGHT, panelOpensAbove, placePanel } from "./src/tray";
import { buildTrayMenu, TOOLTIP_MAX, trayIcon, trayTooltip } from "./src/trayMenu";
import { quitMenuItem, RESTORE_KEY, WAS_CONNECTED_KEY } from "./src/lifecycle";

const MB = 1048576;

const base = {
  configured: true,
  account: "me@example.com",
  state: "connected",
  uploaded: 0,
  downloaded: 0,
  connectedAt: 1,
  revision: 1,
  reporting: false,
  diagnostics: false,
  error: null,
} as const;

/** A 1920×1080 display with a 48-point taskbar at the bottom. */
const screen = {
  bounds: { origin: { x: 0, y: 0 }, size: { width: 1920, height: 1080 } },
  visibleBounds: { origin: { x: 0, y: 0 }, size: { width: 1920, height: 1032 } },
  primary: true,
};
const trayIconAt = (x: number, y: number) => ({ origin: { x, y }, size: { width: 24, height: 24 } });

describe("the tray panel over a taskbar", () => {
  test("over a bottom taskbar it opens above the icon, inside the usable area", () => {
    const icon = trayIconAt(1700, 1044);
    expect(panelOpensAbove(icon, screen, true)).toBe(true);
    expect(placePanel(icon, [screen], PANEL_HEIGHT.full, true)).toEqual({ x: 1550, y: 1032 - PANEL_HEIGHT.full - 8 });
    // The panel's right edge stays clear of the display's.
    expect(placePanel(trayIconAt(1900, 1044), [screen], PANEL_HEIGHT.full, true).x).toBe(1920 - 324 - 8);
  });

  test("an unknown icon position puts it at the corner over the taskbar", () => {
    expect(placePanel(null, [screen], PANEL_HEIGHT.login, true)).toEqual({ x: 1588, y: 1032 - PANEL_HEIGHT.login - 8 });
  });

  test("a taskbar at the top opens it below the icon", () => {
    const top = { ...screen, visibleBounds: { origin: { x: 0, y: 48 }, size: { width: 1920, height: 1032 } } };
    const icon = trayIconAt(1700, 12);
    expect(panelOpensAbove(icon, top, true)).toBe(false);
    expect(placePanel(icon, [top], PANEL_HEIGHT.full, true).y).toBe(52);
    expect(panelOpensAbove(null, top, true)).toBe(false);
  });

  test("the Mac keeps the panel under the menu bar", () => {
    expect(panelOpensAbove(trayIconAt(1700, 1044), screen, false)).toBe(false);
    expect(placePanel(trayIconAt(900, 0), [screen], PANEL_HEIGHT.full, false)).toEqual({ x: 750, y: 28 });
  });
});

describe("the tray icon, tooltip and menu", () => {
  test("Windows has a colored icon set of its own, one per state", () => {
    const states = ["connected", "connecting", "error", "disconnected"] as const;
    const urls = states.map((s) => trayIcon(s, true).url);
    expect(new Set(urls).size).toBe(4);
    for (const s of states) expect(trayIcon(s, true).url).not.toBe(trayIcon(s, false).url);
    expect(trayIcon("disconnecting", true).url).toBe(trayIcon("connecting", true).url);
  });

  test("the tooltip carries the live rates while connected, within Windows' limit", () => {
    const text = trayTooltip(base, { up: 2048, down: 3 * MB }, "en");
    expect(text).toContain("Connected");
    expect(text).toContain("↓ 3.00 MB/s");
    expect(text).toContain("↑ 2.0 KB/s");
    expect(Array.from(text).length).toBeLessThanOrEqual(TOOLTIP_MAX);
    expect(trayTooltip({ ...base, state: "disconnected" }, { up: 1, down: 1 }, "en")).toBe("Dingo · Disconnected");
  });

  test("the menu has no desktop month without one", () => {
    const labels = buildTrayMenu(base, { busy: false, showWindow: () => {}, openSettings: () => {}, toggle: () => {} }, "en").map((i) =>
      "label" in i ? i.label : null,
    );
    expect(labels).toEqual(["Dingo · Connected", "↑ 0 B   ↓ 0 B", null, "Disconnect", null, "Show Dingo", "Settings…", null, "Quit Dingo"]);
  });

  test("shortcuts are written the platform's way", () => {
    expect(shortcutLabel(",", true)).toBe("⌘,");
    expect(shortcutLabel(",", false)).toBe("Ctrl+,");
  });
});

// ── The app, opened as Windows ─────────────────────────────────────────────────

interface Wire {
  configured: boolean;
  account: string | null;
  state: "disconnected" | "connecting" | "connected" | "disconnecting" | "error";
  uploaded: number;
  downloaded: number;
  connectedAt: number | null;
  revision: number;
  reporting: boolean;
  error: string | null;
}

function fakeSystem(initial: Partial<Wire> = {}, opts: { atLogin?: boolean; loginFails?: boolean } = {}) {
  const wire: Wire = {
    configured: true,
    account: "me@example.com",
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 1,
    reporting: false,
    error: null,
    ...initial,
  };
  const log: string[] = [];
  const trays: Record<string, unknown>[] = [];
  let atLogin = opts.atLogin ?? false;
  const loginCalls: boolean[] = [];
  const request = (req: { action: string }) => {
    if (req.action !== "status") log.push(req.action);
    if (req.action === "connect") {
      wire.state = "connected";
      wire.connectedAt = Date.now();
    }
    if (req.action === "disconnect") {
      wire.state = "disconnected";
      wire.connectedAt = null;
    }
    return { kind: "snapshot", snapshot: wire };
  };
  return {
    wire,
    log,
    trays,
    loginCalls,
    modules: {
      "dingo-native": { "Dingo.request": request },
      "nsh/desktop": {
        "Tray.set": (options: Record<string, unknown> | null) => {
          if (options) trays.push(options);
          return null;
        },
        "Application.launchAtLogin": () => atLogin,
        "Application.setLaunchAtLogin": (next: boolean) => {
          loginCalls.push(next);
          if (opts.loginFails) throw new Error("Access is denied.");
          atLogin = next;
        },
      },
    },
  };
}

const WINDOWS = { platform: "windows", width: 380, height: 490, locale: "en" } as const;

async function openWindows(initial: Partial<Wire> = {}, opts: { atLogin?: boolean; loginFails?: boolean; storage?: Record<string, string> } = {}) {
  const sys = fakeSystem(initial, opts);
  const app = await open("./App.tsx", { ...WINDOWS, modules: sys.modules, storage: opts.storage ?? null });
  await app.waitFor("id:connect-toggle");
  return { app, sys };
}

describe("Windows: the window", () => {
  test("the toolbar ends in the app's own caption buttons; maximize only on the wide flow page", async () => {
    const { app } = await openWindows();
    expect(app.shows("id:window-minimize")).toBe(true);
    expect(app.shows("id:window-close")).toBe(true);
    expect(app.count("id:window-maximize")).toBe(0);
    expect(app.accessibility("id:window-close")?.label).toBe("Close");
    await app.press("id:tab-flow");
    await app.waitFor("id:window-maximize");
    expect(app.accessibility("id:window-maximize")?.label).toBe("Maximize");
  });

  test("closing hides the window to the tray, and Dingo keeps running", async () => {
    const { app } = await openWindows();
    await app.window("main").pressClose();
    expect(app.window("main").state()?.visible ?? false).toBe(false);
    expect(app.quit()).toBe(false);
    // Launching Dingo again (or Show Dingo) brings it back.
    await app.reopen();
    expect(app.window("main").state()?.visible).toBe(true);
  });

  test("an explicit quit disconnects, then exits", async () => {
    const { app, sys } = await openWindows({ state: "connected", connectedAt: Date.now() });
    await app.quitRequest();
    await app.waitUntil(() => app.quit());
    expect(sys.log).toContain("disconnect");
    expect(sys.wire.state).toBe("disconnected");
  });

  test("Alt+F4 is the window's close, not a quit: the app stays, still connected", async () => {
    const { app, sys } = await openWindows({ state: "connected", connectedAt: Date.now() });
    await app.keyboard.press("alt+f4");
    await app.wait(1000);
    expect(app.quit()).toBe(false);
    expect(sys.log).not.toContain("disconnect");
    expect(sys.wire.state).toBe("connected");
    // The close it stands for hides the window to the tray, as the caption button does.
    await app.window("main").pressClose();
    expect(app.window("main").state()?.visible ?? false).toBe(false);
    expect(app.quit()).toBe(false);
    expect(sys.wire.state).toBe("connected");
  });

  test("Ctrl+Q, the menu's own Quit key on Windows, quits: disconnects first, then exits", async () => {
    const { app, sys } = await openWindows({ state: "connected", connectedAt: Date.now() });
    await app.keyboard.press("ctrl+q");
    await app.waitUntil(() => app.quit());
    expect(sys.log).toContain("disconnect");
    expect(sys.wire.state).toBe("disconnected");
  });

  test("the menu's Quit keeps the quit role off Alt+F4 on Windows; the Mac keeps its own key", () => {
    expect(quitMenuItem(true)).toEqual({ role: "quit", shortcut: "ctrl+q" });
    expect(quitMenuItem(false)).toEqual({ role: "quit" });
  });

  test("quitting while disconnected exits without a request", async () => {
    const { app, sys } = await openWindows();
    await app.quitRequest();
    await app.waitUntil(() => app.quit());
    expect(sys.log).not.toContain("disconnect");
  });

  test("the tray icon has no title or desktop month on Windows; its tooltip carries the state", async () => {
    const { app, sys } = await openWindows({ state: "connected", connectedAt: Date.now() });
    await app.waitUntil(() => sys.trays.length > 0);
    const last = sys.trays[sys.trays.length - 1] as { title?: unknown; tooltip: string; menu: { label?: string }[] };
    expect(last.title).toBeUndefined();
    expect(last.tooltip).toContain("Connected");
    const labels = last.menu.map((i) => i.label ?? null);
    expect(labels.some((l) => l !== null && l.includes("Calendar"))).toBe(false);
    expect(app.windowIds()).not.toContain("desktop-calendar");
  });
});

describe("Windows: startup settings", () => {
  test("both start off; the sign-in switch calls the system's own setting", async () => {
    const { app, sys } = await openWindows();
    await app.press("id:open-settings");
    await app.waitFor("id:settings-startup");
    expect(app.accessibility("id:settings-launch-at-login")?.checked).toBe("false");
    expect(app.accessibility("id:settings-restore")?.checked).toBe("false");
    expect(app.accessibility("id:settings-restore")?.label).toBe("Restore connection on startup");
    expect(sys.loginCalls).toEqual([]);
    await app.press("id:settings-launch-at-login");
    await app.waitUntil(() => sys.loginCalls.length === 1);
    expect(sys.loginCalls).toEqual([true]);
    await app.waitUntil(() => app.accessibility("id:settings-launch-at-login")?.checked === "true");
  });

  test("a refused change says why and shows the system's value", async () => {
    const { app } = await openWindows({}, { loginFails: true });
    await app.press("id:open-settings");
    await app.press("id:settings-launch-at-login");
    await app.waitFor("id:settings-launch-error");
    expect(app.texts().some((t) => t.includes("Access is denied."))).toBe(true);
    expect(app.accessibility("id:settings-launch-at-login")?.checked).toBe("false");
  });

  test("the restore choice is kept", async () => {
    const { app } = await openWindows();
    await app.press("id:open-settings");
    await app.press("id:settings-restore");
    await app.waitUntil(() => app.storage()[RESTORE_KEY] === "1");
    expect(app.accessibility("id:settings-restore")?.checked).toBe("true");
  });

  test("with restore on, a start reconnects when the tunnel was up as Dingo exited", async () => {
    const { app, sys } = await openWindows({}, { storage: { [RESTORE_KEY]: "1", [WAS_CONNECTED_KEY]: "1" } });
    await app.waitUntil(() => sys.log.includes("connect"));
    expect(sys.log.filter((a) => a === "connect")).toHaveLength(1);
  });

  test("with restore on, a start stays down when the tunnel was down", async () => {
    const { app, sys } = await openWindows({}, { storage: { [RESTORE_KEY]: "1", [WAS_CONNECTED_KEY]: "0" } });
    await app.wait(3000);
    expect(sys.log).not.toContain("connect");
  });

  test("with restore off (the default), a start never connects", async () => {
    const { app, sys } = await openWindows({}, { storage: { [WAS_CONNECTED_KEY]: "1" } });
    await app.wait(3000);
    expect(sys.log).not.toContain("connect");
  });

  test("the tunnel's state is remembered for the next start, not the quit's own disconnect", async () => {
    const { app } = await openWindows({ state: "connected", connectedAt: Date.now() });
    await app.waitUntil(() => app.storage()[WAS_CONNECTED_KEY] === "1");
    await app.quitRequest();
    await app.waitUntil(() => app.quit());
    expect(app.storage()[WAS_CONNECTED_KEY]).toBe("1");
  });
});

describe("the Mac keeps its own", () => {
  test("no caption buttons and no startup settings", async () => {
    const sys = fakeSystem();
    const app = await open("./App.tsx", { platform: "macos", width: 380, height: 490, locale: "en", modules: { "dingo-native": sys.modules["dingo-native"] } });
    await app.waitFor("id:connect-toggle");
    expect(app.count("id:caption-buttons")).toBe(0);
    await app.press("id:open-settings");
    await app.waitFor("id:settings-logout");
    expect(app.count("id:settings-startup")).toBe(0);
  });
});
