// `nsh test`: the app's language. It follows the system at first, the user can pick Simplified Chinese or
// English (kept in Storage), switching rewrites the window at once without touching the session, and every
// request to native says which language to answer in. A fake native module stands in for `Dingo.request`.

import { describe, expect, open, test } from "nsh/test";

const KEY = "dingo.language";

const SEL = {
  email: "id:login-email",
  submit: "id:login-submit",
  notice: "id:login-notice",
  power: "id:connect-toggle",
  openSettings: "id:open-settings",
  back: "id:settings-back",
  picker: "id:language-picker",
  system: "id:language-picker-system",
  zh: "id:language-picker-zh",
  en: "id:language-picker-en",
  setupLink: "id:setup-link",
  update: "id:update-action",
  logout: "id:settings-logout",
} as const;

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
    if (req.action === "connect") {
      wire.state = "connected";
      wire.connectedAt = Date.now();
    }
    if (req.action === "logout") wire.account = null;
    return { kind: "snapshot", snapshot: wire };
  };
  return {
    wire,
    log,
    actions: () => log.filter((r) => r.action !== "status").map((r) => r.action),
    locales: () => new Set(log.map((r) => r.locale)),
    modules: { "dingo-native": { "Dingo.request": request } },
  };
}

const WINDOW = { platform: "macos", width: 380, height: 520 } as const;

const EN_NOTICE = "Signing in uploads your device name and info, plus connection times, domains, routes and traffic, to your service provider.";
const ZH_NOTICE = "登录后，设备名称、设备信息及连接的时间、域名、线路和流量将上传至服务方。";

function has(texts: string[], part: string): boolean {
  return texts.some((t) => t.includes(part));
}

describe("following the system", () => {
  test("an English system gets English, and says so to native", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", modules: native.modules });
    await app.waitFor(SEL.email);
    expect(app.texts()).toContain(EN_NOTICE);
    expect(app.texts()).toContain("Sign in");
    expect(app.accessibility(SEL.email)?.label).toBe("Email");
    expect(native.log.length).toBeGreaterThan(0);
    expect([...native.locales()]).toEqual(["en"]);
  });

  for (const tag of ["zh-CN", "zh-Hans-CN", "zh-Hans"]) {
    test(`${tag} gets Simplified Chinese`, async () => {
      const native = fakeNative();
      const app = await open("./App.tsx", { ...WINDOW, locale: tag, modules: native.modules });
      await app.waitFor(SEL.email);
      expect(app.texts()).toContain(ZH_NOTICE);
      expect([...native.locales()]).toEqual(["zh"]);
    });
  }

  test("a language the app lacks falls back to English", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "fr-FR", modules: native.modules });
    await app.waitFor(SEL.email);
    expect(app.texts()).toContain(EN_NOTICE);
    expect([...native.locales()]).toEqual(["en"]);
  });

  test("the first preferred language the app has wins over the device locale", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", {
      ...WINDOW,
      locale: "en-US",
      localeSettings: { languages: ["fr-FR", "zh-Hans-CN", "en-US"] },
      modules: native.modules,
    });
    await app.waitFor(SEL.email);
    expect(app.texts()).toContain(ZH_NOTICE);
  });

  test("a change of the system language is followed while the choice is 'system'", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", modules: native.modules });
    await app.waitFor(SEL.email);
    expect(app.texts()).toContain(EN_NOTICE);
    await app.setLocaleSettings({ languages: ["zh-Hans-CN"] });
    await app.waitUntil(() => app.texts().includes(ZH_NOTICE));
  });
});

describe("the choice", () => {
  test("the login page offers system, 简体中文 and English; system is selected at first", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", modules: native.modules });
    await app.waitFor(SEL.picker);
    expect(app.accessibility(SEL.picker)?.label).toBe("Language");
    for (const text of ["System", "简体中文", "English"]) expect(app.texts()).toContain(text);
    expect(app.accessibility(SEL.system)?.selected).toBe(true);
    expect(app.accessibility(SEL.zh)?.selected).toBe(false);
    expect(app.storage()[KEY]).toBeUndefined();
  });

  test("choosing relabels the segments in place: names and screen-reader names follow, and none is mounted again", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", modules: native.modules });
    await app.waitFor(SEL.picker);
    expect(app.accessibility(SEL.system)?.label).toBe("System");
    // The segments are the same views before and after: a change of language that mounted them again would
    // mount the whole picker (and drop the keyboard's focus on the segment just chosen) each time.
    const mounted: number[] = [];
    for (const [pick, system, label] of [
      [SEL.zh, "跟随系统", "语言"],
      [SEL.en, "System", "Language"],
      [SEL.zh, "跟随系统", "语言"],
    ] as const) {
      const before = app.workCounts().mountItems;
      await app.press(pick);
      await app.waitUntil(() => app.accessibility(SEL.picker)?.label === label);
      mounted.push(app.workCounts().mountItems - before);
      expect(app.accessibility(SEL.system)?.label).toBe(system);
      expect(app.texts()).toContain(system);
      expect(app.accessibility(pick)?.selected).toBe(true);
    }
    // Measured: 38, 42 and 44 with the segments kept, 72, 114 and 116 when each change made them again.
    for (const n of mounted) expect(n).toBeLessThan(60);
  });

  test("choosing a language on the login page applies at once and is kept", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", modules: native.modules });
    await app.waitFor(SEL.picker);
    await app.press(SEL.zh);
    await app.waitUntil(() => app.texts().includes(ZH_NOTICE));
    expect(app.accessibility(SEL.zh)?.selected).toBe(true);
    expect(app.accessibility(SEL.picker)?.label).toBe("语言");
    await app.waitUntil(() => app.storage()[KEY] === "zh");
    // The next request tells native.
    await app.waitUntil(() => native.log[native.log.length - 1]?.locale === "zh", { timeout: 6000 });

    await app.press(SEL.en);
    await app.waitUntil(() => app.texts().includes(EN_NOTICE));
    await app.waitUntil(() => app.storage()[KEY] === "en");

    await app.press(SEL.system);
    await app.waitUntil(() => app.storage()[KEY] === undefined);
    expect(app.accessibility(SEL.system)?.selected).toBe(true);
  });

  test("a saved choice beats the system language from the first screen", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", storage: { [KEY]: "zh" }, modules: native.modules });
    await app.waitFor(SEL.email);
    expect(app.texts()).toContain(ZH_NOTICE);
    expect(app.texts()).not.toContain(EN_NOTICE);
    expect(app.accessibility(SEL.zh)?.selected).toBe(true);
    // Every request, the very first included, already carries the language shown.
    expect([...native.locales()]).toEqual(["zh"]);
  });

  test("a saved English choice holds on a Chinese system", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "zh-CN", storage: { [KEY]: "en" }, modules: native.modules });
    await app.waitFor(SEL.email);
    expect(app.texts()).toContain(EN_NOTICE);
    expect([...native.locales()]).toEqual(["en"]);
  });

  test("a saved value that is not a choice follows the system", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "zh-CN", storage: { [KEY]: "klingon" }, modules: native.modules });
    await app.waitFor(SEL.email);
    expect(app.texts()).toContain(ZH_NOTICE);
    expect(app.accessibility(SEL.system)?.selected).toBe(true);
  });

  test("the unconfigured page has the choice too", async () => {
    const native = fakeNative({ configured: false });
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", modules: native.modules });
    await app.waitFor(SEL.setupLink);
    expect(app.texts()).toContain("Service not configured");
    expect(app.texts()).toContain("Paste the setup link from your service provider, or open the link.");
    expect(app.accessibility(SEL.setupLink)?.label).toBe("Setup link");
    await app.press(SEL.zh);
    await app.waitUntil(() => app.texts().includes("尚未配置服务"));
    expect(app.texts()).toContain("继续");
    expect(app.accessibility(SEL.setupLink)?.label).toBe("设置链接");
    expect(app.storage()[KEY]).toBe("zh");
  });

  test("the choice fits the narrowest window, in both languages", async () => {
    for (const locale of ["en-US", "zh-CN"]) {
      const native = fakeNative();
      const app = await open("./App.tsx", { platform: "macos", width: 360, height: 460, locale, modules: native.modules });
      await app.waitFor(SEL.picker);
      const box = app.layout(SEL.picker)!;
      expect(box.width).toBeLessThanOrEqual(360 - 2 * 32);
      expect(box.x).toBeGreaterThanOrEqual(0);
      // The sign-in button and the notice stay on screen above the bottom edge.
      const notice = app.layout(SEL.notice)!;
      expect(notice.y + notice.height).toBeLessThanOrEqual(460);
    }
  });
});

describe("signed in", () => {
  async function signedIn(locale: string, extra: Record<string, unknown> = {}) {
    const native = fakeNative({ account: "me@example.com", ...extra });
    const app = await open("./App.tsx", { platform: "macos", width: 410, height: 540, locale, modules: native.modules });
    await app.waitFor(SEL.power);
    return { app, native };
  }

  async function settings(locale: string) {
    const ctx = await signedIn(locale);
    await ctx.app.press(SEL.openSettings);
    await ctx.app.waitFor(SEL.back);
    return ctx;
  }

  test("settings in English", async () => {
    const { app } = await settings("en-US");
    for (const text of ["Settings", "me@example.com", "Configuration", "Sync now", "Version", "Language", "Sign out"]) {
      expect(app.texts()).toContain(text);
    }
    expect(app.accessibility(SEL.back)?.label).toBe("Back");
    expect(app.accessibility("id:settings-account")?.label).toBe("Account me@example.com");
    expect(app.texts().some((t) => /[一-鿿]/.test(t.replace("简体中文", "")))).toBe(false);
  });

  test("switching language in settings keeps the session: still signed in, still connected, nothing re-sent", async () => {
    const { app, native } = await signedIn("zh-CN");
    await app.press(SEL.power);
    await app.waitUntil(() => app.accessibility(SEL.power)?.checked === "true");
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.back);
    expect(app.texts()).toContain("设置");

    await app.press(SEL.en);
    await app.waitUntil(() => app.texts().includes("Sync now"));
    expect(app.texts()).toContain("Settings");
    expect(app.texts()).toContain("me@example.com");
    expect(app.accessibility(SEL.back)?.label).toBe("Back");
    expect(app.storage()[KEY]).toBe("en");

    await app.press(SEL.back);
    await app.waitFor(SEL.power);
    expect(app.accessibility(SEL.power)?.checked).toBe("true");
    expect(app.accessibility(SEL.power)?.label).toBe("Connection");
    expect(app.texts()).toContain("Active TCP");
    // Only the one connect: no logout, no second connect, no sign-in again.
    expect(native.actions()).toEqual(["connect"]);
    // The next request to native is in the new language.
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.back);
    await app.press("id:settings-sync");
    await app.waitUntil(() => native.actions().includes("sync"));
    expect(native.actions()).toEqual(["connect", "sync"]);
    expect(native.log[native.log.length - 1].locale).toBe("en");
    expect(native.log[0].locale).toBe("zh");
  });

  test("the overview in English", async () => {
    const { app } = await signedIn("en-US");
    for (const text of ["Download", "Upload", "Peak", "Downloaded", "Uploaded", "Active TCP", "1 min", "5 min", "Session", "Overview", "Flow"]) {
      expect(app.texts()).toContain(text);
    }
    expect(app.accessibility("id:rate-down")?.label).toBe("Download rate none");
    expect(app.accessibility("id:downloaded")?.label).toBe("Downloaded none");
    expect(app.accessibility("id:rate-wave")?.label).toContain("1 min rate");
    expect(app.accessibility("id:page-tabs")?.label).toBe("Views");
  });

  test("the chart's label and range names follow a language change", async () => {
    const { app } = await signedIn("en-US");
    expect(app.accessibility("id:rate-wave")?.label).toContain("1 min rate, peak download");
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.back);
    await app.press(SEL.zh);
    await app.press(SEL.back);
    await app.waitFor("id:rate-wave");
    expect(app.accessibility("id:rate-wave")?.label).toContain("1 分钟速率，下载峰值");
    await app.press("id:wave-range-5m");
    expect(app.accessibility("id:rate-wave")?.label).toContain("5 分钟速率，下载峰值");
    expect(app.texts()).toContain("1 分钟");
  });

  test("sign out in English asks first", async () => {
    const { app, native } = await settings("en-US");
    await app.press(SEL.logout);
    expect(app.texts()).toContain("Sign out?");
    expect(app.texts()).toContain("This disconnects and revokes this device's sign-in.");
    expect(app.accessibility("id:settings-logout-confirm")?.label).toBe("Confirm sign out");
    await app.press("id:settings-logout-cancel");
    expect(app.texts()).not.toContain("Sign out?");
    expect(native.actions()).not.toContain("logout");
  });

  test("a client error follows the language it is shown in", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", modules: native.modules });
    await app.waitFor(SEL.email);
    await app.press(SEL.submit);
    await app.waitFor("id:login-error");
    expect(app.texts()).toContain("Enter your email and password.");
    await app.press(SEL.zh);
    await app.waitUntil(() => app.texts().includes("请输入邮箱和密码。"));
  });

  test("a bridge failure reads in English", async () => {
    const native = fakeNative();
    native.modules["dingo-native"]["Dingo.request"] = () => {
      throw new Error("bridge down");
    };
    const app = await open("./App.tsx", { ...WINDOW, locale: "en-US", modules: native.modules });
    await app.waitUntil(() => app.texts().some((text) => text.includes("bridge down")));
    expect(app.shows("id:loading")).toBe(true);
    expect(app.shows(SEL.setupLink)).toBe(false);
    expect(app.texts().some((t) => t.includes("Can't reach the Dingo background service: bridge down"))).toBe(true);
  });
});

describe("updates in English", () => {
  const version = { version: "1.0.0", build: 1, nshVersion: "0.10.0", packages: false };
  const found = { version: "1.1.0", notes: "Fixes", url: "https://example.com/Dingo.zip", canInstall: true, shell: false };

  async function settingsWith(updater: Record<string, unknown>, locale = "en-US") {
    const native = fakeNative({ account: "me@example.com" });
    const app = await open("./App.tsx", { ...WINDOW, locale, modules: { ...native.modules, "nsh/updater": updater as Record<string, never> } });
    await app.waitFor(SEL.power);
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.update);
    return app;
  }

  test("no update source, up to date, and a failure with its reason", async () => {
    let app = await settingsWith({ shellInfo: { nshVersion: "0.10.0", packages: false }, checkForUpdate: () => null });
    expect(app.texts()).toContain("Check for updates");
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "This build has no update source."));

    app = await settingsWith({ shellInfo: version, checkForUpdate: () => null });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "You're up to date (1.0.0)"));

    app = await settingsWith({
      shellInfo: version,
      checkForUpdate: () => {
        throw new Error("manifest signature is invalid");
      },
    });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "Update check failed: manifest signature is invalid"));
    expect(app.texts()).toContain("Retry");
  });

  test("an update downloads, with progress, then asks before restarting; a language change rewrites the status", async () => {
    const app = await settingsWith({
      shellInfo: version,
      checkForUpdate: () => found,
      downloadUpdate: () => {},
      installAndRestart: () => {},
    });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "Version 1.1.0 available"));
    expect(app.texts()).toContain("Download");
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0 downloaded"));
    expect(app.texts()).toContain("Restart to update");
    await app.press(SEL.zh);
    await app.waitUntil(() => has(app.texts(), "1.1.0 已下载"));
    expect(app.texts()).toContain("重启并更新");
  });

  test("the restart prompt of a quietly downloaded update reads in the language shown, signed out", async () => {
    const calls: string[] = [];
    const native = fakeNative();
    const app = await open("./App.tsx", {
      ...WINDOW,
      locale: "en-US",
      clock: {},
      modules: {
        ...native.modules,
        "nsh/updater": {
          shellInfo: version,
          checkForUpdate: (options?: { locale?: string }) => {
            calls.push(`check:${options?.locale}`);
            return found;
          },
          downloadUpdate: () => {
            calls.push("download");
          },
          installAndRestart: () => {
            calls.push("install");
          },
        } as unknown as Record<string, never>,
      },
    });
    await app.waitFor(SEL.email);
    await app.wait(15_000);
    await app.waitFor("id:update-notice");
    expect(app.texts()).toContain("Version 1.1.0 is ready. Restart to update.");
    expect(app.texts()).toContain("Later");
    expect(app.texts()).toContain("Restart to update");
    expect(calls).toEqual(["check:en", "download"]);

    await app.press(SEL.zh);
    await app.waitUntil(() => has(app.texts(), "新版本 1.1.0 已下载，重启即可更新。"));
    expect(app.texts()).toContain("稍后");
    expect(calls).not.toContain("install");
  });

  test("the update check asks for notes in the language shown", async () => {
    const locales: unknown[] = [];
    const app = await settingsWith(
      {
        shellInfo: version,
        checkForUpdate: (options?: { locale?: string }) => {
          locales.push(options?.locale);
          return null;
        },
      },
      "en-US",
    );
    await app.press(SEL.update);
    await app.waitUntil(() => locales.length === 1);
    await app.press(SEL.zh);
    await app.press(SEL.update);
    await app.waitUntil(() => locales.length === 2);
    expect(locales).toEqual(["en", "zh-CN"]);
  });
});
