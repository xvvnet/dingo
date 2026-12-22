// `nsh test`: managed traffic reporting as the window presents it, against a fake native module.
// Reporting and diagnostics are the operator's, set by native at sign-in: the window links to
// the privacy notice at login and offers no switches. Nothing here touches the network, the Keychain or the VPN.

import { describe, expect, open, test } from "nsh/test";

const NOTICE = "隐私声明";
const URL = "https://github.com/xvvnet/dingo/blob/main/PRIVACY.md";

function fakeNative(initial: Record<string, unknown> = {}) {
  const wire: Record<string, unknown> = {
    configured: true,
    account: null,
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 3,
    error: null,
    ...initial,
  };
  const log: Record<string, unknown>[] = [];
  const request = (req: Record<string, unknown>) => {
    log.push(req);
    if (req.action === "login") wire.account = String(req.email);
    if (req.action === "logout") wire.account = null;
    return { kind: "snapshot", snapshot: wire };
  };
  return { wire, log, modules: { "dingo-native": { "Dingo.request": request } } };
}

const WINDOW = { platform: "macos", width: 380, height: 520, clock: null, locale: "zh-CN" } as const;

describe("managed reporting", () => {
  test("the privacy link opens the notice in the chosen language without signing in", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor("id:login-email");
    expect(app.texts().filter((t) => t === NOTICE).length).toBe(1);
    for (const word of ["匿名", "加密", "安全", "不会"]) expect(app.texts().some((t) => t.includes(word))).toBe(false);
    expect(app.count("role:link")).toBe(1);
    expect(app.accessibility("id:login-privacy-link")?.label).toBe(NOTICE);
    await app.press("id:login-privacy-link");
    expect(app.openedUrls()).toEqual([URL]);
    await app.press("id:language-picker-en");
    await app.waitFor("text:Privacy Notice");
    await app.press("id:login-privacy-link");
    expect(app.openedUrls()).toEqual([URL, `${URL}#dingo-privacy-notice`]);
    expect(native.log.some((r) => r.action === "login")).toBe(false);
    expect(app.dialogs()).toEqual([]);
  });

  test("an unavailable browser leaves the privacy address to copy", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, platform: "windows", modules: native.modules });
    await app.waitFor("id:login-privacy-link");
    await app.failOpenUrls("https://github.com/*");
    await app.press("id:login-privacy-link");
    await app.waitFor("id:login-privacy-link-url");
    expect(app.texts()).toContain(URL);
  });

  test("signing in sends only the credentials: no reporting or diagnostics actions", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor("id:login-email");
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", "pw");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(native.log.filter((r) => r.action !== "status").map((r) => r.action)).toEqual(["login"]);
    expect(app.shows("id:login-privacy-link")).toBe(false);
  });

  for (const legacy of [{}, { reporting: true, diagnostics: true }, { reporting: false, diagnostics: false }]) {
    test(`settings offer no reporting switches (${JSON.stringify(legacy)})`, async () => {
      const native = fakeNative({ account: "me@example.com", ...legacy });
      const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
      await app.waitFor("id:connect-toggle");
      await app.press("id:open-settings");
      await app.waitFor("id:settings-back");
      expect(app.count("role:switch")).toBe(0);
      expect(app.texts().some((t) => t.includes("上报") || t.includes("诊断"))).toBe(false);
      expect(native.log.some((r) => r.action === "reporting" || r.action === "diagnostics")).toBe(false);
    });
  }
});
