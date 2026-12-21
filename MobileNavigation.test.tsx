// `nsh test`: the iPhone client's tabs and its error notices (src/mobile/App.tsx, parts.tsx, notices.tsx).
// A small fake native module answers typed `Dingo.request` props; every address, account and key here is synthetic.
// What matters: an error shows over the page without moving it, never as a blocking dialog, can be closed,
// shows once however many pages say it, and switching tabs leaves every tab's page where it was.

import { describe, expect, open, test } from "nsh/test";

const KEY_A = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const ZH = { platform: "ios", width: 390, height: 844, locale: "zh-CN", safeArea: { top: 47, bottom: 34, left: 0, right: 0 } } as const;
const EN = { ...ZH, locale: "en-US" } as const;

function fakeNative(initial: Record<string, unknown> = {}) {
  const wire: Record<string, unknown> = {
    configured: true,
    account: null,
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 0,
    error: null,
    serverUrl: "https://dingo.example.com",
    serverKey: KEY_A,
    hasDefaultServer: true,
    isCustomServer: false,
    ...initial,
  };
  const request = (req: Record<string, unknown>) => {
    if (req.action === "productInfo") return { kind: "productInfo", version: "1.6.1", build: "42" };
    if (req.action === "discoverServer") return { kind: "error", error: "offline" };
    if (req.action !== "status") wire.error = null;
    return { kind: "snapshot", snapshot: wire };
  };
  return { wire, modules: { "dingo-native": { "Dingo.request": request } } };
}

describe("error notices", () => {
  test("a sign-in error shows over the page, moves nothing, and is no dialog", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor("id:login-submit");
    const before = app.layout("id:login-submit");
    await app.press("id:login-submit");
    await app.waitFor("id:login-error");
    const after = app.layout("id:login-submit");
    expect(before && after).toBeTruthy();
    expect(after!.y).toBe(before!.y);
    expect(app.dialogs()).toEqual([]);
    // It sits under the status bar, over the page.
    expect(app.layout("id:login-error")!.y).toBeGreaterThanOrEqual(47);
    expect(app.texts().filter((s) => s === "Dismiss").length).toBe(1);
  });

  test("a closed notice goes; the page can still say something new", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor("id:login-submit");
    await app.press("id:login-submit");
    await app.waitFor("id:login-error");
    await app.press("id:login-error-dismiss");
    expect(app.shows("id:login-error")).toBe(false);
    // Fields filled, a different problem (the lookup fails) shows again.
    await app.clear("id:login-server");
    await app.type("id:login-server", "vpn.example.net");
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", "correct-horse");
    await app.press("id:login-submit");
    await app.waitFor("id:login-error");
    expect(app.dialogs()).toEqual([]);
  });

  test("the same error from several tabs shows once, on the tab shown, and closes everywhere", async () => {
    const native = fakeNative({ account: "me@example.com", revision: 3, error: "服务暂时不可用" });
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:overview-error");
    expect(app.texts().filter((s) => s === "服务暂时不可用").length).toBe(1);
    expect(app.shows("id:settings-error")).toBe(false);
    await app.keyboard.press("mod+3");
    await app.waitFor("id:settings-error");
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.texts().filter((s) => s === "服务暂时不可用").length).toBe(1);
    await app.press("id:settings-error-dismiss");
    expect(app.shows("id:settings-error")).toBe(false);
    await app.keyboard.press("mod+1");
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.dialogs()).toEqual([]);
  });
});

describe("tabs", () => {
  test("without a system tab bar the mobile tabs expose selection and switch pages", async () => {
    const native = fakeNative({ account: "me@example.com", revision: 3 });
    const app = await open("./Mobile.tsx", { ...EN, platform: "macos", modules: native.modules });
    await app.waitFor("id:live-card");
    expect(app.accessibility("id:tab-overview")?.selected).toBe(true);
    expect(app.accessibility("id:tab-flow")?.label).toBe("Flow");
    await app.press("id:tab-flow");
    await app.waitFor("id:mobile-flow");
    expect(app.accessibility("id:tab-overview")?.selected).toBe(false);
    expect(app.accessibility("id:tab-flow")?.selected).toBe(true);
    await app.keyboard.press("mod+3");
    expect(app.accessibility("id:tab-settings")?.selected).toBe(true);
  });

  test("a hidden tab keeps its size and its scroll position", async () => {
    const native = fakeNative({ account: "me@example.com", revision: 3 });
    const app = await open("./App.tsx", { ...ZH, height: 568, modules: native.modules });
    await app.waitFor("id:live-card");
    const pane = app.layout("id:pane-overview");
    await app.scroll("id:mobile-overview", 160);
    const scrolled = app.layout("id:live-card")!.y;
    await app.keyboard.press("mod+2");
    await app.waitFor("id:mobile-flow");
    expect(app.shows("id:live-card")).toBe(false);
    await app.keyboard.press("mod+3");
    await app.keyboard.press("mod+1");
    await app.waitFor("id:live-card");
    expect(app.layout("id:live-card")!.y).toBe(scrolled);
    expect(app.layout("id:pane-overview")!.height).toBe(pane!.height);
  });

  test("only the tab shown takes presses and is read", async () => {
    const native = fakeNative({ account: "me@example.com", revision: 3 });
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:connect-toggle");
    expect(app.shows("id:mobile-settings")).toBe(false);
    await app.keyboard.press("mod+3");
    await app.waitFor("id:mobile-settings");
    expect(app.shows("id:connect-toggle")).toBe(false);
  });
});
