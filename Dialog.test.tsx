// `nsh test`: the desktop's confirmation dialog (`src/ui/controls/Dialog.tsx`), through its two uses: signing out in
// Settings and confirming the service in setup. The rules every confirmation shares: the focus starts on Cancel,
// Tab goes round inside the dialog, Escape and the backdrop cancel and send nothing, the focus goes back to what had
// it, and Return pressed again (or held) never confirms. Where the focus is, is read from what Return does: it presses
// the focused button. Every address, account and key here is synthetic.

import { describe, expect, open, test } from "nsh/test";
import { value } from "./src/ui/palette";
import type { Scheme, TokenName } from "./src/ui/palette";

type App = Awaited<ReturnType<typeof open>>;

const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const KEY_B = "+//7//v/+//7//v/+//7//v/+//7//v/+//7//v/+/8=";
const URL = "https://dingo.example.com";
const DESKTOP = { platform: "macos", width: 380, height: 520 } as const;
const EN = { ...DESKTOP, locale: "en-US" } as const;
const ZH = { ...DESKTOP, locale: "zh-CN" } as const;

const SEL = {
  openSettings: "id:open-settings",
  logout: "id:settings-logout",
  logoutQuestion: "id:logout-question",
  logoutCancel: "id:settings-logout-cancel",
  logoutConfirm: "id:settings-logout-confirm",
  logoutBackdrop: "id:settings-logout-dialog-backdrop",
  link: "id:setup-link",
  next: "id:setup-continue",
  confirm: "id:setup-confirm",
  cancel: "id:setup-cancel",
  title: "id:setup-confirm-title",
  backdrop: "id:setup-confirm-dialog-backdrop",
} as const;

function fakeNative(initial: Record<string, unknown> = {}, opts: { slowSetServer?: boolean } = {}) {
  const wire: Record<string, unknown> = {
    configured: true,
    account: "me@example.com",
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 0,
    reporting: false,
    error: null,
    serverUrl: URL,
    serverKey: KEY,
    hasDefaultServer: true,
    isCustomServer: false,
    ...initial,
  };
  const log: Record<string, unknown>[] = [];
  const request = async (req: Record<string, unknown>) => {
    log.push(req);
    if (req.action === "productInfo") return { kind: "productInfo", version: "1.6.6", build: "18" };
    wire.error = null;
    if (req.action === "logout") wire.account = null;
    if (req.action === "setServer") {
      if (opts.slowSetServer) await new Promise((resolve) => setTimeout(resolve, 200));
      Object.assign(wire, { serverUrl: req.url, serverKey: req.publicKey, configured: true, account: null });
    }
    return { kind: "snapshot", snapshot: wire };
  };
  return {
    actions: () => log.filter((r) => r.action !== "status").map((r) => r.action),
    count: (action: string) => log.filter((r) => r.action === action).length,
    modules: { "dingo-native": { "Dingo.request": request } },
  };
}

function link(url: string, key: string): string {
  return `dingo://setup?url=${encodeURIComponent(url)}&key=${encodeURIComponent(key)}`;
}

async function settings(window: typeof EN | typeof ZH = EN) {
  const native = fakeNative();
  const app = await open("./App.tsx", { ...window, modules: native.modules });
  await app.waitFor(SEL.openSettings);
  await app.press(SEL.openSettings);
  await app.waitFor(SEL.logout);
  return { app, native };
}

async function asked(app: App) {
  await app.press(SEL.logout);
  await app.waitFor(SEL.logoutQuestion);
}

/** Opens the question from the keyboard: Shift+Tab from nowhere lands on the last control of the page, the sign-out button. */
async function askedByKeyboard(app: App) {
  await app.keyboard.press("shift+tab");
  await app.keyboard.press("enter");
  await app.waitFor(SEL.logoutQuestion);
}

describe("signing out", () => {
  test("it names itself an alert dialog, with the question as its title", async () => {
    const { app } = await settings();
    await asked(app);
    expect(app.accessibility("id:settings-logout-dialog")?.role).toBe("alertdialog");
    expect(app.accessibility("id:settings-logout-dialog")?.label).toBe("Sign out?");
    expect(app.accessibility(SEL.logoutConfirm)?.label).toBe("Confirm sign out");
    expect(app.texts()).toContain("This disconnects and revokes this device's sign-in.");
  });

  test("the focus starts on Cancel: Return right after it opens cancels and signs nothing out", async () => {
    const { app, native } = await settings();
    await asked(app);
    await app.keyboard.press("enter");
    expect(app.shows(SEL.logoutQuestion)).toBe(false);
    expect(native.actions()).not.toContain("logout");
  });

  test("Tab goes to the sign-out button, and round again to Cancel", async () => {
    const { app, native } = await settings();
    await asked(app);
    await app.keyboard.press("tab");
    await app.keyboard.press("tab");
    await app.keyboard.press("enter");
    expect(app.shows(SEL.logoutQuestion)).toBe(false);
    expect(native.actions()).not.toContain("logout");

    await asked(app);
    await app.keyboard.press("tab");
    await app.keyboard.press("enter");
    await app.waitUntil(() => native.actions().includes("logout"));
    expect(native.count("logout")).toBe(1);
  });

  test("Shift+Tab from Cancel wraps to the sign-out button and stays inside the dialog", async () => {
    const { app, native } = await settings();
    await asked(app);
    await app.keyboard.press("shift+tab");
    await app.keyboard.press("enter");
    await app.waitUntil(() => native.actions().includes("logout"));
    expect(native.count("logout")).toBe(1);
  });

  test("Escape cancels and the focus goes back to the sign-out button", async () => {
    const { app, native } = await settings();
    await askedByKeyboard(app);
    await app.keyboard.press("escape");
    expect(app.shows(SEL.logoutQuestion)).toBe(false);
    expect(native.actions()).not.toContain("logout");
    // The sign-out button has the focus again: Return opens the question once more.
    await app.keyboard.press("enter");
    await app.waitFor(SEL.logoutQuestion);
    expect(native.actions()).not.toContain("logout");
  });

  test("a press on the backdrop cancels", async () => {
    const { app, native } = await settings();
    await asked(app);
    // Outside the card: the corner of the window.
    await app.press(SEL.logoutBackdrop, { position: { x: 8, y: 8 } });
    expect(app.shows(SEL.logoutQuestion)).toBe(false);
    expect(native.actions()).not.toContain("logout");
  });

  test("the card sits in the middle of the window", async () => {
    const { app } = await settings();
    await asked(app);
    const card = app.layout(SEL.logoutQuestion);
    const cancel = app.layout(SEL.logoutCancel);
    expect(card).not.toBeNull();
    expect(cancel).not.toBeNull();
    // 260 wide with 18 of padding and a border: the question spans the card's inside, centered in the 380 window.
    expect(Math.round((card?.x ?? 0) + (card?.width ?? 0) / 2)).toBe(190);
    expect((cancel?.y ?? 0) > (card?.y ?? 0)).toBe(true);
  });

  test("the Cancel button cancels, and the focus goes back to the sign-out button", async () => {
    const { app, native } = await settings();
    await askedByKeyboard(app);
    await app.keyboard.press("enter");
    expect(app.shows(SEL.logoutQuestion)).toBe(false);
    await app.keyboard.press("enter");
    await app.waitFor(SEL.logoutQuestion);
    expect(native.actions()).not.toContain("logout");
  });

  test("the sign-out button signs out once", async () => {
    const { app, native } = await settings();
    await asked(app);
    await app.press(SEL.logoutConfirm);
    await app.waitUntil(() => native.actions().includes("logout"));
    expect(app.shows(SEL.logoutQuestion)).toBe(false);
    expect(native.count("logout")).toBe(1);
  });

  test("Tab never leaves the dialog: the page behind takes no key meanwhile", async () => {
    const { app, native } = await settings();
    await asked(app);
    // Four tabs round a dialog of two buttons end on Cancel again, whatever the page holds behind it.
    for (let i = 0; i < 4; i++) await app.keyboard.press("tab");
    await app.keyboard.press("enter");
    expect(app.shows(SEL.logoutQuestion)).toBe(false);
    expect(native.actions().filter((a) => a !== "productInfo")).toEqual([]);
  });

  test("it reads in Chinese", async () => {
    const { app } = await settings(ZH);
    await app.press(SEL.logout);
    await app.waitFor(SEL.logoutQuestion);
    expect(app.accessibility("id:settings-logout-dialog")?.label).toBe(app.texts().find((t) => t.endsWith("？") || t.endsWith("?")));
    expect(app.accessibility(SEL.logoutCancel)?.label).toBe("取消");
  });
});

describe("confirming the service", () => {
  async function offered(initial: Record<string, unknown> = {}, window: typeof EN | typeof ZH = EN, opts: { slowSetServer?: boolean } = {}) {
    const native = fakeNative({ configured: false, account: null, serverUrl: "", serverKey: "", hasDefaultServer: false, ...initial }, opts);
    const app = await open("./App.tsx", { ...window, modules: native.modules });
    await app.waitFor(SEL.link);
    await app.type(SEL.link, link("https://vpn.example.net", KEY_B));
    await app.submit(SEL.link);
    await app.waitFor(SEL.confirm);
    return { app, native };
  }

  test("it is an alert dialog over the form, with its question and the service in it", async () => {
    const { app } = await offered();
    expect(app.accessibility("id:setup-confirm-dialog")?.role).toBe("alertdialog");
    expect(app.accessibility("id:setup-confirm-dialog")?.label).toBe("Use this service?");
    expect(app.texts()).toContain("vpn.example.net");
    expect(app.shows(SEL.link)).toBe(true);
  });

  test("the focus starts on Cancel: Return again, after the link's own Return, confirms nothing", async () => {
    const { app, native } = await offered();
    await app.keyboard.press("enter");
    await app.waitUntil(() => !app.shows(SEL.confirm));
    expect(native.actions()).toEqual([]);
  });

  test("Tab reaches the confirm button, which sends the service once", async () => {
    const { app, native } = await offered();
    await app.keyboard.press("tab");
    await app.keyboard.press("enter");
    await app.waitUntil(() => native.actions().includes("setServer"));
    expect(native.count("setServer")).toBe(1);
  });

  test("Escape cancels; the form still holds what was entered", async () => {
    const { app, native } = await offered();
    await app.keyboard.press("escape");
    await app.waitUntil(() => !app.shows(SEL.confirm));
    expect(app.value(SEL.link)).toBe(link("https://vpn.example.net", KEY_B));
    expect(native.actions()).toEqual([]);
  });

  test("a press on the backdrop cancels", async () => {
    const { app, native } = await offered();
    await app.press(SEL.backdrop, { position: { x: 8, y: 8 } });
    await app.waitUntil(() => !app.shows(SEL.confirm));
    expect(native.actions()).toEqual([]);
  });

  test("while the change is on its way Escape and the backdrop leave it open, and a second press sends nothing more", async () => {
    const { app, native } = await offered({}, EN, { slowSetServer: true });
    const first = app.press(SEL.confirm);
    await first;
    await app.keyboard.press("escape").catch(() => {});
    await app.press(SEL.backdrop, { position: { x: 8, y: 8 } }).catch(() => {});
    await app.press(SEL.confirm).catch(() => {});
    await app.waitUntil(() => native.actions().includes("setServer"));
    expect(native.count("setServer")).toBe(1);
  });

  test("signed in, the same dialog warns that the account goes, and still starts on Cancel", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor(SEL.openSettings);
    await app.openWithUrl(link("https://other.example.org", KEY_B));
    await app.waitFor(SEL.confirm);
    expect(app.texts()).toContain("Switch and sign out");
    expect(app.accessibility("id:setup-confirm-dialog")?.role).toBe("alertdialog");
    await app.keyboard.press("enter");
    await app.waitUntil(() => !app.shows(SEL.confirm));
    expect(native.actions().filter((a) => a !== "productInfo")).toEqual([]);

    await app.openWithUrl(link("https://other.example.org", KEY_B));
    await app.waitFor(SEL.confirm);
    await app.keyboard.press("tab");
    await app.keyboard.press("enter");
    await app.waitUntil(() => native.actions().includes("setServer"));
    expect(native.count("setServer")).toBe(1);
  });

  test("it reads in Chinese", async () => {
    const { app } = await offered({}, ZH);
    expect(app.accessibility(SEL.confirm)?.label).toBe("使用此服务");
    expect(app.accessibility(SEL.cancel)?.label).toBe("取消");
    expect(app.accessibility("id:setup-confirm-dialog")?.label).toBe("使用此服务？");
  });
});

// ── The label on the confirm fills: read from the real dialog, in both appearances ─────────────────────────────────

/** A color as `app.viewStyle` and `app.spanStyle` report it (`#rrggbbaa`) as red, green, blue (0 to 255) and alpha (0 to 1). */
function channels(hex: string): [number, number, number, number] {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})?$/.exec(hex);
  if (!m) throw new Error(`not a color the test reads: ${hex}`);
  return [parseInt(m[1], 16), parseInt(m[2], 16), parseInt(m[3], 16), m[4] ? parseInt(m[4], 16) / 255 : 1];
}

/** The WCAG contrast ratio of `ink` over `fill`, a fill that is opaque. */
function contrast(ink: string, fill: string): number {
  const [fr, fg, fb, fa] = channels(fill);
  expect(fa).toBe(1);
  const [r, g, b, a] = channels(ink);
  const mixed = [r, g, b].map((c, i) => c * a + [fr, fg, fb][i] * (1 - a));
  const light = (rgb: number[]) => {
    const f = (c: number) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]);
  };
  const [hi, lo] = [light(mixed), light([fr, fg, fb])].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

/** A theme color (written `#rrggbb`) as the app reports it. */
function seen(scheme: Scheme, name: TokenName): string {
  return value(scheme, name).toLowerCase() + "ff";
}

describe("the confirm button's label", () => {
  for (const scheme of ["light", "dark"] as const) {
    test(`${scheme}: sign out (the red fill) and use this service (the ember fill) read at 4.5:1 or more, in the theme's own ink`, async () => {
      const native = fakeNative();
      const app = await open("./App.tsx", { ...EN, colorScheme: scheme, modules: native.modules });
      await app.waitFor(SEL.openSettings);
      await app.press(SEL.openSettings);
      await app.waitFor(SEL.logout);
      await app.press(SEL.logout);
      await app.waitFor(SEL.logoutQuestion);
      const fill = app.viewStyle(SEL.logoutConfirm)?.backgroundColor ?? "";
      const ink = app.spanStyle(`${SEL.logoutConfirm} >> text:Sign out`).color;
      // The red is the appearance's own destructive, and the label is the ink the theme makes for fills.
      expect(`${scheme} fill: ${fill}`).toBe(`${scheme} fill: ${seen(scheme, "destructive")}`);
      expect(`${scheme} ink: ${ink}`).toBe(`${scheme} ink: ${seen(scheme, "primary-foreground")}`);
      expect(contrast(ink, fill) >= 4.5 ? "ok" : `${scheme} sign out: ${contrast(ink, fill).toFixed(2)}:1`).toBe("ok");
    });

    test(`${scheme}: the setup confirmation's ember fill carries the same ink`, async () => {
      const native = fakeNative({ configured: false, account: null, serverUrl: "", serverKey: "", hasDefaultServer: false });
      const app = await open("./App.tsx", { ...EN, colorScheme: scheme, modules: native.modules });
      await app.waitFor(SEL.link);
      await app.type(SEL.link, link("https://vpn.example.net", KEY_B));
      await app.submit(SEL.link);
      await app.waitFor(SEL.confirm);
      const fill = app.viewStyle(SEL.confirm)?.backgroundColor ?? "";
      const ink = app.spanStyle(`${SEL.confirm} >> text:Use service`).color;
      expect(`${scheme} fill: ${fill}`).toBe(`${scheme} fill: ${seen(scheme, "primary")}`);
      expect(`${scheme} ink: ${ink}`).toBe(`${scheme} ink: ${seen(scheme, "primary-foreground")}`);
      expect(contrast(ink, fill) >= 4.5 ? "ok" : `${scheme} use this service: ${contrast(ink, fill).toFixed(2)}:1`).toBe("ok");
    });
  }
});
