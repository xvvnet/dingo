// `nsh test`: headless UI tests of the whole app against a fake native module.
//
// `Dingo.request` is replaced (`open`'s `modules`) by `fakeNative`, a small
// state machine that speaks the same typed props as ext/dingo-native and records every
// request. Nothing here touches the network, the Keychain or the VPN.

import { setLocale } from "nsh/i18n";
import { beforeEach, describe, expect, open, test } from "nsh/test";
import { formatBytes, formatDuration, stateText, truncate } from "./src/format";
import { buildTrayMenu, trayAction, trayIcon, trayTooltip } from "./src/trayMenu";

// What the UI exposes to tests (testIDs set in src/ui and src/Settings.tsx).
const SEL = {
  email: "id:login-email",
  password: "id:login-password",
  login: "id:login-submit",
  loginError: "id:login-error",
  power: "id:connect-toggle",
  statusDetail: "id:status-detail",
  statusTitle: "id:status-title",
  account: "id:account",
  openSettings: "id:open-settings",
  setupLink: "id:setup-link",
  back: "id:settings-back",
  tabOverview: "id:tab-overview",
  tabFlow: "id:tab-flow",
  wave: "id:rate-wave",
  waveTip: "id:wave-tip",
  waveSelection: "id:wave-selection",
  waveClear: "id:wave-selection-clear",
  notice: "id:login-notice",
  sync: "id:settings-sync",
  logout: "id:settings-logout",
  logoutConfirm: "id:settings-logout-confirm",
  logoutCancel: "id:settings-logout-cancel",
  update: "id:update-action",
  updateNotice: "id:update-notice",
  noticeRestart: "id:update-notice-restart",
  noticeLater: "id:update-notice-later",
  noticeRetry: "id:update-notice-retry",
  settingsError: "id:settings-error",
  settingsErrorDismiss: "id:settings-error-dismiss",
} as const;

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

const PASSWORD = "correct-horse";

/** A stand-in for `Dingo.request`: typed request props in, a typed snapshot response out. */
function fakeNative(initial: Partial<Wire> = {}, opts: { slowConnect?: boolean } = {}) {
  const wire: Wire = {
    configured: true,
    account: null,
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 0,
    reporting: false,
    error: null,
    ...initial,
  };
  const log: Record<string, unknown>[] = [];
  let broken = false;
  /** Like native, an error is reported once: the poll after it reads null. */
  let pending: string | null = null;
  const respond = () => {
    wire.error = pending;
    pending = null;
    return { kind: "snapshot", snapshot: wire };
  };
  const request = (req: Record<string, unknown>) => {
    if (broken) throw new Error("bridge down");
    log.push(req);
    if (req.action !== "status") wire.error = null;
    switch (req.action) {
      case "status":
        return respond();
      case "login":
        if (req.password === PASSWORD) {
          wire.account = String(req.email);
          wire.revision = 1;
        } else {
          pending = "邮箱或密码不正确";
          return respond();
        }
        break;
      case "connect":
        if (opts.slowConnect) {
          // Native starts the tunnel and answers at once; it reads "connecting" until the test finishes it.
          wire.state = "connecting";
          break;
        }
        wire.state = "connected";
        wire.connectedAt = Date.now();
        break;
      case "disconnect":
        wire.state = "disconnected";
        wire.connectedAt = null;
        break;
      case "sync":
        wire.revision += 1;
        break;
      case "reporting":
        wire.reporting = req.enabled === true;
        break;
      case "logout":
        wire.account = null;
        wire.state = "disconnected";
        wire.connectedAt = null;
        wire.reporting = false;
        wire.revision = 0;
        break;
    }
    return { kind: "snapshot", snapshot: wire };
  };
  return {
    wire,
    log,
    /** The next poll reports `message` once, as native does for a failure it noticed. */
    failNext: (message: string) => {
      pending = message;
    },
    finishConnect: () => {
      wire.state = "connected";
      wire.connectedAt = Date.now();
    },
    breakBridge: () => {
      broken = true;
    },
    actions: () => log.filter((r) => r.action !== "status").map((r) => r.action),
    modules: { "dingo-native": { "Dingo.request": request } },
  };
}

// These tests read the Chinese UI: the system language is Simplified Chinese on purpose (`nsh test` opens in en-US).
// English and the language preference are in Language.test.tsx.
const WINDOW = { platform: "macos", width: 410, height: 540, locale: "zh-CN" } as const;

function has(texts: string[], part: string): boolean {
  return texts.some((t) => t.includes(part));
}

async function signedIn(initial: Partial<Wire> = {}, opts: { slowConnect?: boolean; clock?: boolean } = {}) {
  const native = fakeNative({ account: "me@example.com", revision: 3, ...initial }, opts);
  const app = await open("./App.tsx", { ...WINDOW, modules: native.modules, clock: opts.clock ? {} : null });
  await app.waitFor(SEL.power);
  return { app, native };
}

describe("startup", () => {
  test("an unconfigured build says so, opens setup and offers no login", async () => {
    const native = fakeNative({ configured: false });
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor(SEL.setupLink);
    expect(app.texts()).toContain("尚未配置服务");
    expect(app.shows(SEL.openSettings)).toBe(false);
    expect(app.shows(SEL.email)).toBe(false);
    expect(app.shows(SEL.power)).toBe(false);
    expect(native.actions()).toEqual([]);
  });

  test("every request to native says which language to answer in", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor(SEL.email);
    await app.type(SEL.email, "me@example.com");
    await app.type(SEL.password, PASSWORD);
    await app.press(SEL.login);
    await app.waitFor(SEL.power);
    await app.press(SEL.power);
    await app.waitFor("text:已连接");
    expect(native.log.length).toBeGreaterThanOrEqual(3);
    for (const request of native.log) expect(request.locale).toBe("zh");
  });

  test("a dead bridge is reported, not hidden", async () => {
    const native = fakeNative({ configured: true });
    native.breakBridge();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitUntil(() => app.texts().some((text) => text.includes("bridge down")));
    expect(app.shows("id:loading")).toBe(true);
    expect(app.shows(SEL.setupLink)).toBe(false);
    expect(has(app.texts(), "无法与 Dingo 后台通信")).toBe(true);
  });

  test("a configured, signed-out build shows the login form and says once what signing in uploads", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor(SEL.email);
    expect(app.texts()).toContain("Dingo");
    // One line: device name/info, time, domain, route and bytes go to the operator. No switch to hide it behind.
    const notice = app.texts().filter((t) => t.includes("上传"));
    expect(notice).toEqual(["登录后，设备名称、设备信息及连接的时间、域名、线路和流量将上传至服务方。"]);
    expect(app.shows(SEL.notice)).toBe(true);
    expect(app.count("role:switch")).toBe(0);
    expect(app.shows(SEL.password)).toBe(true);
    // Enabled on purpose: pressing it empty explains what is missing.
    expect(app.enabled(SEL.login)).toBe(true);
    expect(app.shows("id:connect-toggle")).toBe(false);
  });
});

describe("login", () => {
  test("empty fields are rejected locally with guidance", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor(SEL.email);
    await app.press(SEL.login);
    await app.waitFor(SEL.loginError);
    expect(app.texts()).toContain("请输入邮箱和密码。");
    expect(native.actions()).toEqual([]);
  });

  test("a wrong password stays readable across polls, until the user edits the form", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules, clock: {} });
    await app.waitFor(SEL.email);
    await app.type(SEL.email, "me@example.com");
    await app.type(SEL.password, "nope");
    await app.press(SEL.login);
    await app.waitFor(SEL.loginError);
    // Native reported it once; two polls later it must still be on screen.
    await app.wait(5000);
    expect(native.log.filter((r) => r.action === "status").length).toBeGreaterThanOrEqual(2);
    expect(app.texts()).toContain("邮箱或密码不正确");
    await app.type(SEL.password, "nope2");
    await app.waitFor(SEL.loginError, { state: "gone" });
  });

  test("a wrong password shows the native error and stays on the form", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor(SEL.email);
    await app.type(SEL.email, "me@example.com");
    await app.type(SEL.password, "nope");
    await app.press(SEL.login);
    await app.waitFor(SEL.loginError);
    expect(app.texts()).toContain("邮箱或密码不正确");
    expect(app.shows(SEL.power)).toBe(false);
    expect(native.log.find((r) => r.action === "login")).toMatchObject({ email: "me@example.com", password: "nope" });
  });

  test("the right password lands on the dashboard", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor(SEL.email);
    await app.type(SEL.email, "  me@example.com ");
    await app.type(SEL.password, PASSWORD);
    await app.press(SEL.login);
    await app.waitFor(SEL.power);
    expect(app.texts()).toContain("未连接");
    expect(app.shows(SEL.notice)).toBe(false);
    expect(native.log.find((r) => r.action === "login")).toMatchObject({ email: "me@example.com" });
  });
});

describe("overview", () => {
  test("the switch connects and disconnects", async () => {
    const { app, native } = await signedIn();
    expect(app.texts()).toContain("未连接");
    await app.press(SEL.power);
    await app.waitFor("text:已连接");
    await app.press(SEL.power);
    await app.waitFor("text:未连接");
    expect(native.actions()).toEqual(["connect", "disconnect"]);
  });

  test("traffic shown is what native reports", async () => {
    const { app, native } = await signedIn();
    await app.press(SEL.power);
    await app.waitFor("text:已连接");
    native.wire.uploaded = 2048;
    native.wire.downloaded = 5 * 1024 * 1024;
    await app.waitUntil(() => app.accessibility("id:uploaded")?.label === "本次上传 2.00 KB", { timeout: 6000 });
    expect(app.accessibility("id:downloaded")?.label).toBe("本次下载 5.00 MB");
  });

  test("a tunnel that is still connecting can be cancelled", async () => {
    const { app, native } = await signedIn({}, { slowConnect: true });
    await app.press(SEL.power);
    await app.waitFor("text:正在连接…");
    // The switch stays live (and on) while it connects, and pressing it cancels.
    expect(app.enabled(SEL.power)).toBe(true);
    expect(app.accessibility(SEL.power)?.checked).toBe("true");
    await app.press(SEL.power);
    await app.waitFor("text:未连接");
    expect(native.actions()).toEqual(["connect", "disconnect"]);
    expect(app.texts()).not.toContain("已连接");
  });

  test("a slow connect shows connecting, then connected", async () => {
    const { app, native } = await signedIn({}, { slowConnect: true });
    await app.press(SEL.power);
    await app.waitFor("text:正在连接…");
    native.finishConnect();
    await app.waitFor("text:已连接", { timeout: 6000 });
    expect(native.actions()).toEqual(["connect"]);
  });

  test("a stale error from status polling cannot interrupt an active connect", async () => {
    const { app, native } = await signedIn({}, { slowConnect: true });
    await app.press(SEL.power);
    await app.waitFor("text:正在连接…");

    // Model a poll that observes the old disconnected/error edge while the same
    // user connect request is still waiting for NetworkExtension to advance.
    native.wire.state = "error";
    native.failNext("VPN tunnel failed to start");
    await app.wait(2500);
    expect(app.texts()).toContain("正在连接…");
    expect(app.texts()).not.toContain("VPN tunnel failed to start");

    native.finishConnect();
    await app.waitFor("text:已连接", { timeout: 6000 });
  });

  test("a connection error stays readable across polls, then clears", async () => {
    const { app, native } = await signedIn({}, { clock: true });
    const message = "无法连接到服务器，请检查网络后重试。";
    native.wire.state = "error";
    native.failNext(message);
    await app.waitFor(`text:${message}`, { timeout: 6000 });
    // Native stops saying it after one poll; the screen keeps it.
    await app.wait(6000);
    expect(app.texts()).toContain(message);
    expect(app.texts()).toContain("连接出错");
    await app.wait(30_000);
    expect(app.texts()).not.toContain(message);
    expect(app.enabled(SEL.power)).toBe(true);
  });

  test("states make no claim about encryption or safety", async () => {
    const { app, native } = await signedIn({}, { clock: true });
    for (const state of ["connecting", "connected", "disconnecting", "error"] as const) {
      native.wire.state = state;
      native.wire.connectedAt = state === "connected" ? Date.now() : null;
      await app.wait(2500);
      expect(has(app.texts(), "加密")).toBe(false);
      expect(has(app.texts(), "安全")).toBe(false);
    }
  });
});

describe("rates and waveform", () => {
  /** Connects, then has native move `down` and `up` bytes per second for `seconds`. */
  async function flowing(down: number, up: number, seconds: number, extra: Partial<Wire> & { activeTcp?: number } = {}) {
    const native = fakeNative({ account: "me@example.com", state: "connected", connectedAt: 1, ...extra });
    let tick = 0;
    const traffic = () => {
      const sampledAt = tick++ * 500;
      native.wire.downloaded = down * sampledAt / 1000;
      native.wire.uploaded = up * sampledAt / 1000;
      return { connectedAt: 1, sessionEpoch: 0, sampledAt, uploaded: native.wire.uploaded, downloaded: native.wire.downloaded };
    };
    const modules = { "dingo-native": { ...native.modules["dingo-native"], "Dingo.traffic": traffic } };
    const app = await open("./App.tsx", { ...WINDOW, modules, clock: {} });
    await app.waitFor("text:已连接");
    await app.wait(seconds * 1000);
    return { app, native };
  }

  test("a connected overview samples twice a second between status polls and stops on disconnect", async () => {
    const native = fakeNative({ account: "me@example.com", state: "connected", connectedAt: 1 });
    let reads = 0;
    const traffic = () => {
      const tick = reads++;
      return { sessionEpoch: 0, connectedAt: 1, sampledAt: tick * 500, uploaded: 0, downloaded: tick * 1048576 };
    };
    const modules = { "dingo-native": { ...native.modules["dingo-native"], "Dingo.traffic": traffic } };
    const app = await open("./App.tsx", { ...WINDOW, modules, clock: {} });
    await app.waitFor(SEL.power);
    await app.waitUntil(() => reads >= 1);
    const polls = native.log.length;
    await app.wait(750);
    await app.waitUntil(() => app.accessibility("id:rate-down")?.label === "下载速率 2.00 MB/s");
    expect(native.log.length).toBe(polls);
    expect(reads).toBeGreaterThanOrEqual(2);
    await app.press(SEL.power);
    await app.waitFor("text:未连接");
    const stopped = reads;
    await app.wait(1200);
    expect(reads).toBe(stopped);
  });

  test("the hero reads the live download rate, upload, peak and active TCP from native", async () => {
    const { app } = await flowing(2 * 1024 * 1024, 100 * 1024, 12, { activeTcp: 17 });
    await app.waitUntil(() => (app.accessibility("id:rate-down")?.label ?? "").startsWith("下载速率 2.00 MB/s"));
    expect(app.texts()).toContain("MB/s");
    expect(app.texts()).toContain("100 KB/s");
    expect(app.texts()).toContain("2.00 MB/s");
    expect(app.texts()).toContain("17");
  });

  test("disconnected, the status says so once and the figures are empty", async () => {
    const { app } = await signedIn();
    expect(app.texts().filter((t) => t === "未连接")).toHaveLength(1);
    expect(app.accessibility("id:rate-down")?.label).toBe("下载速率 无");
    expect(app.accessibility("id:downloaded")?.label).toBe("本次下载 无");
    expect(app.texts().filter((t) => t === "—").length).toBeGreaterThanOrEqual(3);
  });

  test("hovering reads one moment; the range tabs switch the window of time", async () => {
    const { app } = await flowing(1024 * 1024, 64 * 1024, 20);
    await app.hover(SEL.wave);
    await app.waitFor(SEL.waveTip);
    expect(has(app.texts(), "↓ 1.00 MB/s")).toBe(true);
    expect(has(app.texts(), "↑ 64.0 KB/s")).toBe(true);
    expect(app.accessibility("id:wave-range-1m")?.selected).toBe(true);
    await app.press("id:wave-range-5m");
    await app.waitUntil(() => app.accessibility("id:wave-range-5m")?.selected === true);
    expect(app.accessibility(SEL.wave)?.label).toContain("5 分钟速率");
    await app.press("id:wave-range-session");
    await app.waitUntil(() => app.accessibility("id:wave-range-session")?.selected === true);
  });

  test("dragging across the waveform selects a span and totals its bytes; it can be cleared", async () => {
    const { app } = await flowing(1024 * 1024, 0, 60);
    await app.press("id:wave-range-1m");
    const box = app.layout(SEL.wave)!;
    expect(box).not.toBeNull();
    await app.drag(SEL.wave, { x: -Math.round(box.width * 0.4) });
    await app.waitFor(SEL.waveSelection);
    const text = app.texts().find((t) => t.startsWith("已选"))!;
    // About 0.4 of a minute at 1 MB/s.
    expect(text).toMatch(/^已选 2\d 秒 · ↓ 2\d\.\d MB · ↑ 0 B$/);
    await app.press(SEL.waveClear);
    await app.waitFor(SEL.waveSelection, { state: "gone" });
  });
});

describe("pages and window", () => {
  test("the flow tab widens the window onto a light page and keeps the switch in the toolbar", async () => {
    const { app, native } = await signedIn();
    const main = app.window("main");
    const before = main.state()!.bounds.size.width;
    expect(before).toBeLessThan(560);
    await app.press(SEL.tabFlow);
    await app.waitUntil(() => (main.state()?.bounds.size.width ?? 0) >= 600);
    expect(app.accessibility(SEL.tabFlow)?.selected).toBe(true);
    expect(app.shows(SEL.wave)).toBe(false);
    await app.press(SEL.power);
    await app.waitFor("text:已连接");
    expect(native.actions()).toEqual(["connect"]);
    await app.press(SEL.tabOverview);
    await app.waitUntil(() => (main.state()?.bounds.size.width ?? 9999) < 560);
    expect(app.shows(SEL.wave)).toBe(true);
  });

  test("settings goes back to the page it was opened from", async () => {
    const { app } = await signedIn();
    await app.press(SEL.tabFlow);
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.back);
    expect(app.shows("id:page-tabs")).toBe(false);
    await app.press(SEL.back);
    await app.waitUntil(() => app.accessibility(SEL.tabFlow)?.selected === true);
  });

  test("signed out or unconfigured, the toolbar offers no pages", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...WINDOW, modules: native.modules });
    await app.waitFor(SEL.email);
    expect(app.shows("id:page-tabs")).toBe(false);
    expect(app.shows(SEL.openSettings)).toBe(false);
  });
});

describe("settings", () => {
  async function openSettings(initial: Partial<Wire> = {}) {
    const ctx = await signedIn(initial);
    await ctx.app.press(SEL.openSettings);
    await ctx.app.waitFor(SEL.back);
    return ctx;
  }

  test("opens from the overview and goes back", async () => {
    const { app } = await openSettings();
    expect(app.texts()).toContain("设置");
    expect(app.texts()).toContain("me@example.com");
    expect(app.shows(SEL.power)).toBe(false);
    await app.press(SEL.back);
    await app.waitFor(SEL.power);
  });

  test("has no reporting or diagnostics switches", async () => {
    const { app } = await openSettings();
    expect(app.count("role:switch")).toBe(0);
    expect(app.shows("id:reporting-switch")).toBe(false);
    expect(app.shows("id:diagnostics-switch")).toBe(false);
    expect(has(app.texts(), "上报")).toBe(false);
  });

  test("sync asks native for the newest configuration", async () => {
    const { app, native } = await openSettings();
    await app.press(SEL.sync);
    await app.waitUntil(() => native.wire.revision === 4);
    expect(native.actions()).toContain("sync");
  });

  test("an error is readable in settings and can be dismissed", async () => {
    const { app, native } = await openSettings();
    native.wire.state = "error";
    native.failNext("配置校验失败，请稍后重试。");
    await app.waitFor(SEL.settingsError, { timeout: 6000 });
    await app.wait(2500);
    expect(app.texts()).toContain("配置校验失败，请稍后重试。");
    await app.press(SEL.settingsErrorDismiss);
    await app.waitFor(SEL.settingsError, { state: "gone" });
  });

  test("logout asks first, can be cancelled, and returns to login", async () => {
    const { app, native } = await openSettings();
    await app.press(SEL.logout);
    expect(has(app.texts(), "退出登录？")).toBe(true);
    await app.press(SEL.logoutCancel);
    expect(has(app.texts(), "退出登录？")).toBe(false);
    expect(native.actions()).not.toContain("logout");

    await app.press(SEL.logout);
    await app.press(SEL.logoutConfirm);
    await app.waitFor(SEL.email);
    expect(native.actions()).toContain("logout");
    expect(app.shows(SEL.back)).toBe(false);
  });
});

describe("updates", () => {
  const version = { version: "1.0.0", build: 1, nshVersion: "0.10.0", packages: false };
  const found = { version: "1.1.0", notes: "修复若干问题", url: "https://example.com/Dingo.zip", canInstall: true, shell: false };

  async function settingsWith(updater: Record<string, unknown> | null) {
    const native = fakeNative({ account: "me@example.com", revision: 3 });
    const modules = updater ? { ...native.modules, "nsh/updater": updater as Record<string, never> } : native.modules;
    const app = await open("./App.tsx", { ...WINDOW, modules });
    await app.waitFor(SEL.power);
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.update);
    return app;
  }

  test("without an update source it says so instead of claiming up to date", async () => {
    const app = await settingsWith({
      // A value, not a function: a function stand-in answers with a promise, and `shellInfo` is read synchronously.
      shellInfo: { nshVersion: "0.10.0", packages: false },
      checkForUpdate: () => {
        throw new Error("must not be asked");
      },
    });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "没有配置更新源"));
    expect(has(app.texts(), "已是最新")).toBe(false);
  });

  test("up to date", async () => {
    const app = await settingsWith({ shellInfo: version, checkForUpdate: () => null });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "已是最新版本（1.0.0）"));
  });

  test("a failed or unsigned check is shown with its reason and can be retried", async () => {
    let calls = 0;
    const app = await settingsWith({
      shellInfo: version,
      checkForUpdate: () => {
        calls += 1;
        throw new Error("manifest signature is invalid");
      },
    });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "manifest signature is invalid"));
    expect(has(app.texts(), "检查更新失败")).toBe(true);
    await app.press(SEL.update);
    await app.waitUntil(() => calls === 2);
  });

  test("a signed update downloads, then asks before restarting", async () => {
    const calls: string[] = [];
    const app = await settingsWith({
      shellInfo: version,
      checkForUpdate: () => found,
      downloadUpdate: (onProgress?: (p: { received: number; total: number }) => void) => {
        calls.push("download");
        if (typeof onProgress === "function") onProgress({ received: 512, total: 1024 });
      },
      installAndRestart: () => {
        calls.push("install");
      },
    });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "发现新版本 1.1.0"));
    expect(app.texts()).toContain("修复若干问题");
    expect(calls).toEqual([]);

    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0 已下载"));
    expect(calls).toEqual(["download"]);

    await app.press(SEL.update);
    await app.waitUntil(() => calls.includes("install"));
  });

  test("an update that cannot self-install opens its download page", async () => {
    const app = await settingsWith({
      shellInfo: version,
      checkForUpdate: () => ({ ...found, canInstall: false }),
    });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "发现新版本 1.1.0"));
    await app.press(SEL.update);
    await app.waitUntil(() => app.openedUrls().length === 1);
    expect(app.openedUrls()).toEqual(["https://example.com/Dingo.zip"]);
  });
});

describe("automatic updates", () => {
  const version = { version: "1.0.0", build: 1, nshVersion: "0.10.0", packages: false };
  const found = { version: "1.1.0", notes: "修复若干问题", url: "https://example.com/Dingo.zip", canInstall: true, shell: false };
  const FIRST_CHECK = 15_000;
  const EVERY = 6 * 60 * 60 * 1000;

  /** The app on a manual clock; `wire` is native's state (signed out by default: updates do not wait for a login). */
  async function launch(updater: Record<string, unknown>, wire: Partial<Wire> = {}) {
    const native = fakeNative(wire);
    const app = await open("./App.tsx", {
      ...WINDOW,
      clock: {},
      modules: { ...native.modules, "nsh/updater": updater as Record<string, never> },
    });
    return { app, native };
  }

  function recorder(overrides: Record<string, unknown> = {}) {
    const calls: string[] = [];
    const updater = {
      shellInfo: version,
      checkForUpdate: () => {
        calls.push("check");
        return found;
      },
      downloadUpdate: () => {
        calls.push("download");
      },
      installAndRestart: () => {
        calls.push("install");
      },
      ...overrides,
    };
    return { calls, updater };
  }

  test("a signed-out app finds and downloads a release quietly, then asks before restarting", async () => {
    const { calls, updater } = recorder();
    const { app } = await launch(updater);
    await app.waitFor(SEL.email);
    // Nothing happens at once: a launch settles first.
    expect(calls).toEqual([]);
    expect(app.shows(SEL.updateNotice)).toBe(false);

    await app.wait(FIRST_CHECK);
    await app.waitFor(SEL.updateNotice);
    expect(calls).toEqual(["check", "download"]);
    expect(has(app.texts(), "新版本 1.1.0 已下载，重启即可更新。")).toBe(true);
    // The login form is still there, untouched by the prompt.
    expect(app.shows(SEL.email)).toBe(true);

    await app.press(SEL.noticeRestart);
    await app.waitUntil(() => calls.includes("install"));
    expect(calls).toEqual(["check", "download", "install"]);
  });

  test("with the VPN connected the prompt says a restart interrupts it, and never restarts by itself", async () => {
    const { calls, updater } = recorder();
    const { app } = await launch(updater, { account: "me@example.com", state: "connected", connectedAt: Date.now() });
    await app.waitFor(SEL.power);
    await app.wait(FIRST_CHECK);
    await app.waitFor(SEL.updateNotice);
    expect(has(app.texts(), "重启会暂时中断 VPN 连接")).toBe(true);
    await app.clock!.fastForward(EVERY * 2);
    expect(calls).not.toContain("install");
  });

  test("Later puts the prompt off for this launch; Settings still offers the restart", async () => {
    const { calls, updater } = recorder();
    const { app } = await launch(updater, { account: "me@example.com", revision: 3 });
    await app.waitFor(SEL.power);
    await app.wait(FIRST_CHECK);
    await app.waitFor(SEL.updateNotice);
    await app.press(SEL.noticeLater);
    await app.waitFor(SEL.updateNotice, { state: "gone" });

    await app.press(SEL.openSettings);
    await app.waitUntil(() => has(app.texts(), "1.1.0 已下载"));
    await app.press(SEL.update);
    await app.waitUntil(() => calls.includes("install"));
  });

  test("a build without an update source asks for nothing", async () => {
    const { calls, updater } = recorder({ shellInfo: { nshVersion: "0.10.0", packages: false } });
    const { app } = await launch(updater);
    await app.waitFor(SEL.email);
    await app.clock!.fastForward(EVERY * 2);
    expect(calls).toEqual([]);
    expect(app.shows(SEL.updateNotice)).toBe(false);
  });

  test("a pre-release, or an update that cannot install itself, is not downloaded on its own", async () => {
    for (const offered of [{ ...found, version: "1.2.0-beta.1" }, { ...found, canInstall: false }]) {
      const { calls, updater } = recorder({
        checkForUpdate: () => {
          calls.push("check");
          return offered;
        },
      });
      const { app } = await launch(updater, { account: "me@example.com", revision: 3 });
      await app.waitFor(SEL.power);
      await app.wait(FIRST_CHECK);
      await app.waitUntil(() => calls.includes("check"));
      await app.press(SEL.openSettings);
      await app.waitUntil(() => has(app.texts(), "发现新版本"));
      expect(calls).toEqual(["check"]);
      expect(app.shows(SEL.updateNotice)).toBe(false);
      expect(app.openedUrls()).toEqual([]);
    }
  });

  test("a failed quiet check says nothing and is tried again later", async () => {
    let n = 0;
    const { calls, updater } = recorder({
      checkForUpdate: () => {
        n += 1;
        calls.push("check");
        if (n === 1) throw new Error("offline");
        return found;
      },
    });
    const { app } = await launch(updater);
    await app.waitFor(SEL.email);
    await app.wait(FIRST_CHECK);
    await app.waitUntil(() => n === 1);
    await app.wait(1000);
    expect(has(app.texts(), "offline")).toBe(false);
    expect(has(app.texts(), "检查更新失败")).toBe(false);
    expect(app.shows(SEL.updateNotice)).toBe(false);

    await app.clock!.fastForward(EVERY);
    await app.waitFor(SEL.updateNotice);
    expect(calls).toEqual(["check", "check", "download"]);
  });

  test("a failed quiet download is told in Settings only, and the next check tries again", async () => {
    let tries = 0;
    const { calls, updater } = recorder({
      downloadUpdate: () => {
        tries += 1;
        calls.push("download");
        if (tries === 1) throw new Error("disk full");
      },
    });
    const { app } = await launch(updater, { account: "me@example.com", revision: 3 });
    await app.waitFor(SEL.power);
    await app.wait(FIRST_CHECK);
    await app.waitUntil(() => tries === 1);
    await app.wait(1000);
    expect(app.shows(SEL.updateNotice)).toBe(false);
    await app.press(SEL.openSettings);
    await app.waitUntil(() => has(app.texts(), "disk full"));
    await app.press(SEL.back);

    await app.clock!.fastForward(EVERY);
    await app.waitFor(SEL.updateNotice);
    expect(calls).toEqual(["check", "download", "check", "download"]);
  });

  test("waking with both timers due runs one check and holds the download for restart", async () => {
    const { calls, updater } = recorder();
    const { app } = await launch(updater, { account: "me@example.com", revision: 3 });
    await app.waitFor(SEL.power);
    // Simulate sleep through startup and the first periodic check.
    await app.clock!.fastForward(EVERY);
    await app.waitFor(SEL.updateNotice);
    expect(calls).toEqual(["check", "download"]);
    await app.clock!.fastForward(EVERY * 2);
    expect(calls).toEqual(["check", "download"]);
  });

  test("a restart that fails is told in the prompt and can be retried", async () => {
    let installs = 0;
    const { calls, updater } = recorder({
      installAndRestart: () => {
        installs += 1;
        calls.push("install");
        if (installs === 1) throw new Error("app is read-only");
      },
    });
    const { app } = await launch(updater);
    await app.waitFor(SEL.email);
    await app.wait(FIRST_CHECK);
    await app.waitFor(SEL.noticeRestart);
    await app.press(SEL.noticeRestart);
    await app.waitUntil(() => has(app.texts(), "app is read-only"));
    await app.waitFor(SEL.noticeRetry);

    await app.press(SEL.noticeRetry);
    await app.waitFor(SEL.noticeRestart);
    expect(calls).toEqual(["check", "download", "install", "check", "download"]);
    await app.press(SEL.noticeRestart);
    await app.waitUntil(() => installs === 2);
  });

  test("manual updates are unchanged: a found update waits for the button", async () => {
    const { calls, updater } = recorder();
    const { app } = await launch(updater, { account: "me@example.com", revision: 3 });
    await app.waitFor(SEL.power);
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.update);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "发现新版本 1.1.0"));
    expect(calls).toEqual(["check"]);
    expect(app.shows(SEL.updateNotice)).toBe(false);
  });
});

describe("menu bar", () => {
  beforeEach(() => setLocale("zh-CN"));
  const base = {
    configured: true,
    account: "me@example.com",
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 1,
    reporting: false,
    diagnostics: false,
    error: null,
  } as const;
  let calls: string[] = [];
  beforeEach(() => {
    calls = [];
  });
  const actions = (busy = false) => ({
    busy,
    showWindow: () => void calls.push("show"),
    openSettings: () => void calls.push("settings"),
    toggle: () => void calls.push("toggle"),
  });
  const labels = (items: ReturnType<typeof buildTrayMenu>) =>
    items.map((i) => ("type" in i && i.type === "separator" ? "-" : ((i as { label?: string }).label ?? "")));

  test("disconnected: offers connect", () => {
    const items = buildTrayMenu(base, actions());
    expect(labels(items)).toEqual(["Dingo · 未连接", "-", "连接", "-", "显示 Dingo", "设置…", "-", "退出 Dingo"]);
    expect(trayAction(base, false)).toMatchObject({ label: "连接", disabled: false });
  });

  test("connected: shows session traffic and offers disconnect", () => {
    const s = { ...base, state: "connected", uploaded: 1024, downloaded: 3 * 1024 * 1024 } as const;
    const items = buildTrayMenu(s, actions());
    expect(labels(items)).toContain("↑ 1.00 KB   ↓ 3.00 MB");
    expect(labels(items)).toContain("断开连接");
    expect(trayTooltip(s)).toBe("Dingo · 已连接");
  });

  test("busy or moving disables the primary action", () => {
    expect(trayAction(base, true).disabled).toBe(true);
    expect(trayAction({ ...base, state: "disconnecting" }, false)).toMatchObject({ label: "正在断开…", disabled: true });
    // Cancelling a connect stays possible while the connect request is still running.
    expect(trayAction({ ...base, state: "connecting" }, false)).toMatchObject({ label: "取消连接", disabled: false });
    expect(trayAction({ ...base, state: "connecting" }, true)).toMatchObject({ label: "取消连接", disabled: false });
  });

  test("signed out sends the user to the window; unconfigured cannot connect", () => {
    const out = { ...base, account: null };
    expect(trayAction(out, false)).toMatchObject({ label: "登录…", needsWindow: true });
    const items = buildTrayMenu(out, actions());
    const primary = items.find((i) => (i as { label?: string }).label === "登录…") as { onSelect?: () => void };
    primary.onSelect?.();
    expect(calls).toContain("show");
    expect(trayAction({ ...base, configured: false }, false)).toMatchObject({ disabled: true });
    expect(trayTooltip({ ...base, configured: false })).toContain("尚未配置");
  });

  test("errors are listed, truncated, and window actions are wired", () => {
    const s = { ...base, state: "error", error: "x".repeat(100) } as const;
    const items = buildTrayMenu(s, actions());
    const warn = labels(items).find((l) => l.startsWith("⚠"));
    expect(warn).toBeDefined();
    expect(Array.from(warn!).length).toBeLessThanOrEqual(42);
    for (const label of ["显示 Dingo", "设置…", "连接"]) {
      (items.find((i) => (i as { label?: string }).label === label) as { onSelect?: () => void }).onSelect?.();
    }
    expect(calls).toContain("show");
    expect(calls).toContain("settings");
    expect(calls).toContain("toggle");
  });

  test("the icon is a bundled SVG (a template on macOS) that differs by state", () => {
    const urls = (["disconnected", "connecting", "connected", "error"] as const).map((state) => trayIcon(state).url);
    expect(new Set(urls).size).toBe(4);
    for (const url of urls) expect(url.endsWith(".svg") || url.includes("svg")).toBe(true);
    expect(trayIcon("disconnecting").url).toBe(trayIcon("connecting").url);
  });
});

describe("format", () => {
  beforeEach(() => setLocale("zh-CN"));
  test("bytes", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1023)).toBe("1023 B");
    expect(formatBytes(1536)).toBe("1.50 KB");
    expect(formatBytes(12.34 * 1024 * 1024)).toBe("12.3 MB");
    expect(formatBytes(256 * 1024 ** 3)).toBe("256 GB");
    expect(formatBytes(-5)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
  });

  test("durations", () => {
    expect(formatDuration(0)).toBe("00:00");
    expect(formatDuration(65_000)).toBe("01:05");
    expect(formatDuration(3_725_000)).toBe("1:02:05");
    expect(formatDuration(90_061_000)).toBe("1天 01:01:01");
    expect(formatDuration(-1)).toBe("00:00");
  });

  test("state names and truncation", () => {
    expect(stateText("connecting")).toBe("正在连接…");
    expect(stateText("error")).toBe("连接出错");
    expect(truncate("你好世界", 10)).toBe("你好世界");
    expect(truncate("你好世界你好世界", 5)).toBe("你好世界…");
  });
});
