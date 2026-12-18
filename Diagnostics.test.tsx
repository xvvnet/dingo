// `nsh test`: managed traffic reporting as the window presents it, against a fake native module.
// Reporting and diagnostics are the operator's, set by native at sign-in: the window discloses
// them once at login and offers no switches. Nothing here touches the network, the Keychain or the VPN.

import { describe, expect, open, test } from "nsh/test";

const NOTICE = "登录后，设备名称、设备信息及连接的时间、域名、线路和流量将上传至服务方。";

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
  const request = (json: string): string => {
    const req = JSON.parse(json) as Record<string, unknown>;
    log.push(req);
    if (req.action === "login") wire.account = String(req.email);
    if (req.action === "logout") wire.account = null;
    return JSON.stringify(wire);
  };
  return { wire, log, modules: { "dingo-native": { "Dingo.request": request } } };
}

const WINDOW = { platform: "macos", width: 380, height: 520, clock: null, locale: "zh-CN" } as const;

describe("managed reporting", () => {
  test("the login page says once, in one line, what signing in uploads", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor("id:login-email");
    expect(app.texts().filter((t) => t === NOTICE).length).toBe(1);
    // It names what goes (time, domain, route, bytes) and claims nothing it cannot keep.
    for (const word of ["时间", "域名", "线路", "流量"]) expect(NOTICE.includes(word)).toBe(true);
    for (const word of ["匿名", "加密", "安全", "不会"]) expect(app.texts().some((t) => t.includes(word))).toBe(false);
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
    expect(app.shows("id:login-notice")).toBe(false);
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
