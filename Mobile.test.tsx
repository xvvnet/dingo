// `nsh test`: the iPhone and iPad client (src/mobile/**), opened headless as iOS. A fake native module stands
// in for `Dingo.request` and records every request; every address, account and key here is synthetic.
// What matters most: nothing of the user's is sent before they trust the service, a changed key is never
// taken quietly, the camera is asked for only on a tap, and polling stops in the background.

import { describe, expect, open, test } from "nsh/test";
import { isLink, normalizeAddress } from "./src/mobile/service";
import { dayHours } from "./src/mobile/Flow";

// Synthetic Ed25519 public keys (32 bytes each, standard base64) and their SHA-256 fingerprints.
const KEY_A = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const FP_A = "630D CD29 66C4 3366";
const KEY_B = "+//7//v/+//7//v/+//7//v/+//7//v/+//7//v/+/8=";
const FP_B = "D25D EC8A EA68 03B4";

const DEFAULT_URL = "https://dingo.example.com";
const OTHER_URL = "https://vpn.example.net";
const PASSWORD = "correct-horse";
const PRIVACY_URL = "https://github.com/xvvnet/dingo/blob/main/PRIVACY.md";
const link = (url: string, key: string) => `dingo://setup?url=${encodeURIComponent(url)}&key=${encodeURIComponent(key)}`;

const ZH = { platform: "ios", width: 390, height: 844, locale: "zh-CN", safeArea: { top: 47, bottom: 34, left: 0, right: 0 } } as const;
const EN = { ...ZH, locale: "en-US" } as const;

interface Wire extends Record<string, unknown> {
  configured: boolean;
  account: string | null;
  state: string;
  serverUrl: string;
  serverKey: string;
  hasDefaultServer: boolean;
  isCustomServer: boolean;
}

function fakeNative(initial: Partial<Wire> = {}) {
  const wire: Wire = {
    configured: true,
    account: null,
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 0,
    error: null,
    serverUrl: DEFAULT_URL,
    serverKey: KEY_A,
    hasDefaultServer: true,
    isCustomServer: false,
    ...initial,
  };
  const log: Record<string, unknown>[] = [];
  let discover: (url: string) => Record<string, unknown> = () => ({ ok: false, error: "offline" });
  let scan: () => Record<string, unknown> = () => ({ ok: false, error: "cancelled" });
  const request = (json: string): string => {
    const req = JSON.parse(json) as Record<string, unknown>;
    log.push(req);
    switch (req.action) {
      case "discoverServer":
        return JSON.stringify(discover(String(req.url)));
      case "scanSetupLink":
        return JSON.stringify(scan());
      case "productInfo":
        return JSON.stringify({ ok: true, version: "1.6.1", build: "42" });
    }
    wire.error = null;
    switch (req.action) {
      case "setServer":
        if (req.url !== wire.serverUrl || req.publicKey !== wire.serverKey) {
          wire.account = null;
          wire.state = "disconnected";
        }
        Object.assign(wire, { serverUrl: req.url, serverKey: req.publicKey, configured: true, isCustomServer: wire.hasDefaultServer });
        break;
      case "resetServer":
        Object.assign(wire, { serverUrl: DEFAULT_URL, serverKey: KEY_A, isCustomServer: false, account: null });
        break;
      case "login":
        if (req.password === PASSWORD) {
          wire.account = String(req.email);
          wire.revision = 1;
        } else wire.error = "邮箱或密码不正确";
        break;
      case "connect":
        wire.state = "connected";
        wire.connectedAt = Date.now();
        break;
      case "disconnect":
        wire.state = "disconnected";
        wire.connectedAt = null;
        break;
      case "sync":
        wire.revision = Number(wire.revision) + 1;
        break;
      case "logout":
        wire.account = null;
        wire.state = "disconnected";
        break;
    }
    return JSON.stringify(wire);
  };
  return {
    wire,
    log,
    onDiscover: (f: (url: string) => Record<string, unknown>) => {
      discover = f;
    },
    onScan: (f: () => Record<string, unknown>) => {
      scan = f;
    },
    actions: () => log.filter((r) => r.action !== "status").map((r) => r.action),
    statusCount: () => log.filter((r) => r.action === "status").length,
    /** Whether the password ever reached native. */
    sentPassword: () => log.some((r) => r.password !== undefined),
    modules: { "dingo-native": { "Dingo.request": request } },
  };
}

async function fillLogin(app: Awaited<ReturnType<typeof open>>, address: string | null, key?: string) {
  if (address !== null) {
    await app.clear("id:login-server");
    await app.type("id:login-server", address);
  }
  if (key !== undefined) {
    if (!app.shows("id:login-key")) await app.press("id:login-key-toggle");
    await app.type("id:login-key", key);
  }
  await app.type("id:login-email", "me@example.com");
  await app.type("id:login-password", PASSWORD);
}

async function signedIn(initial: Partial<Wire> = {}, options: Record<string, unknown> = ZH) {
  const native = fakeNative({ account: "me@example.com", revision: 3, ...initial });
  const app = await open("./App.tsx", { ...options, modules: native.modules });
  await app.waitFor("id:connect-toggle");
  return { app, native };
}

describe("helpers", () => {
  test("addresses typed on a phone get https, links are recognized", () => {
    expect(normalizeAddress(" vpn.example.net ")).toBe("https://vpn.example.net");
    expect(normalizeAddress("http://localhost:8080")).toBe("http://localhost:8080");
    expect(isLink(link(OTHER_URL, KEY_B))).toBe(true);
    expect(isLink("vpn.example.net")).toBe(false);
  });

  test("a day's hours are summed in local time", () => {
    const at = new Date(2026, 2, 18, 9).getTime();
    const rows = dayHours(
      [
        { at, uploaded: 10, downloaded: 30 },
        { at: at + 3600_000, uploaded: 1, downloaded: 2 },
        { at: new Date(2026, 2, 19, 9).getTime(), uploaded: 99, downloaded: 99 },
      ],
      2026,
      3,
      18,
    );
    expect(rows[9]).toEqual({ hour: 9, up: 10, down: 30 });
    expect(rows[10]).toEqual({ hour: 10, up: 1, down: 2 });
    expect(rows.reduce((n, r) => n + r.up + r.down, 0)).toBe(43);
  });
});

describe("entry", () => {
  test("iOS gets the mobile client, not the desktop window", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:mobile-login");
    expect(app.shows("id:open-settings")).toBe(false);
    expect(app.shows("id:setup-link")).toBe(false);
    // No camera, no discovery, no update check at launch: only status reads.
    expect(native.actions()).toEqual([]);
  });
});

describe("privacy notice", () => {
  test("the sign-in page links the full notice, in the reader's language, and sends nothing", async () => {
    for (const [options, url] of [
      [ZH, PRIVACY_URL],
      [EN, `${PRIVACY_URL}#dingo-privacy-notice`],
    ] as const) {
      const native = fakeNative();
      const app = await open("./App.tsx", { ...options, modules: native.modules });
      await app.waitFor("id:login-privacy-link");
      expect(app.texts().some((s) => s.includes("隐私声明") && s.includes("Privacy Notice"))).toBe(true);
      await app.press("id:login-privacy-link");
      expect(app.openedUrls()).toEqual([url]);
      expect(app.shows("id:login-privacy-link-url")).toBe(false);
      expect(native.actions()).toEqual([]);
    }
  });

  test("when the link cannot open, the address is shown to copy", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor("id:login-privacy-link");
    await app.failOpenUrls("https://github.com/*");
    await app.press("id:login-privacy-link");
    await app.waitFor("id:login-privacy-link-url");
    expect(app.texts()).toContain(`${PRIVACY_URL}#dingo-privacy-notice`);
  });

  test("the notice names what the service receives and what is not sent by default", async () => {
    const app = await open("./App.tsx", { ...EN, modules: fakeNative().modules });
    await app.waitFor("id:login-notice");
    const text = app.texts().join("\n");
    for (const part of ["device's ID", "OS", "processor architecture", "app version", "connection state", "traffic totals", "no device name", "live connection list"]) {
      expect(text).toContain(part);
    }
  });
});

describe("signing in", () => {
  test("the built-in service is already trusted: no question, the credentials go once", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    expect(app.value("id:login-server")).toBe("dingo.example.com");
    expect(app.texts().some((s) => s.includes("不上传设备名称、逐条连接的域名与线路，也不上传实时连接列表"))).toBe(true);
    await fillLogin(app, null);
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(app.dialogs()).toEqual([]);
    expect(native.actions()).toEqual(["login"]);
  });

  test("a new address: its key is read, shown with its fingerprint, and nothing is sent until trusted", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    native.onDiscover((url) => ({ ok: true, url, key: KEY_B }));
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    expect(app.value("id:login-server")).toBe("");
    await fillLogin(app, "vpn.example.net");

    app.onDialog(() => "取消");
    await app.press("id:login-submit");
    expect(app.dialogs()).toHaveLength(1);
    expect(app.dialogs()[0].title).toBe("信任此服务？");
    expect(app.dialogs()[0].message).toContain(FP_B);
    expect(app.dialogs()[0].message).toContain("并未经过验证");
    expect(native.actions()).toEqual(["discoverServer"]);
    expect(native.sentPassword()).toBe(false);

    app.onDialog(() => "信任并继续");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(native.actions()).toEqual(["discoverServer", "discoverServer", "setServer", "login"]);
    expect(native.log.find((r) => r.action === "setServer")).toMatchObject({ url: OTHER_URL, publicKey: KEY_B, source: "discovered" });
  });

  test("a reply that names another address is ignored", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    native.onDiscover(() => ({ ok: true, url: "https://evil.example.org", key: KEY_B }));
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, "vpn.example.net");
    await app.press("id:login-submit");
    await app.waitFor("id:login-error");
    expect(app.texts().some((s) => s.includes("与所填地址不符"))).toBe(true);
    expect(app.dialogs()).toEqual([]);
    expect(native.sentPassword()).toBe(false);
  });

  test("a failed lookup says why and sends nothing", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, "vpn.example.net");
    await app.press("id:login-submit");
    await app.waitFor("id:login-error");
    expect(app.texts().some((s) => s.includes("Couldn't read the key from this address: offline"))).toBe(true);
    expect(native.sentPassword()).toBe(false);
  });

  test("a typed key is pinned: never looked up, and its trust prompt does not call it unverified", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, "vpn.example.net", KEY_B);
    expect(app.texts().some((s) => s.includes(FP_B))).toBe(true);
    app.onDialog(() => "信任并继续");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(native.actions()).toEqual(["setServer", "login"]);
    expect(app.dialogs()[0].message).not.toContain("并未经过验证");
    // Typed in is the default source: left out of the request, as before.
    expect(Object.keys(native.log.find((r) => r.action === "setServer") ?? {})).not.toContain("source");
  });

  test("a different key for the service in use is never taken quietly", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, null, KEY_B);
    app.onDialog(() => "取消");
    await app.press("id:login-submit");
    expect(app.dialogs()[0].title).toBe("服务公钥已变更");
    expect(app.dialogs()[0].message).toContain(FP_A);
    expect(app.dialogs()[0].message).toContain(FP_B);
    expect(app.dialogs()[0].buttons).toContain("改用新公钥");
    expect(native.actions()).toEqual([]);

    app.onDialog(() => "改用新公钥");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(native.actions()).toEqual(["setServer", "login"]);
  });

  test("empty credentials are refused before anything else", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await app.press("id:login-submit");
    await app.waitFor("id:login-error");
    expect(app.texts()).toContain("请输入邮箱和密码");
    expect(native.actions()).toEqual([]);
  });

  test("a wrong password shows native's message and keeps the form", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", "nope");
    await app.press("id:login-submit");
    await app.waitFor("id:login-error");
    expect(app.texts()).toContain("邮箱或密码不正确");
    expect(app.shows("id:connect-toggle")).toBe(false);
  });
});

describe("setup links and scanning", () => {
  test("a link that opened the app fills the fields with its key pinned; it is confirmed before use", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules, urlScheme: link(OTHER_URL, KEY_B) });
    await app.waitFor("id:login-key");
    expect(app.value("id:login-server")).toBe("vpn.example.net");
    expect(app.value("id:login-key")).toBe(KEY_B);
    expect(native.actions()).toEqual([]);
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", PASSWORD);
    app.onDialog(() => "信任并继续");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(app.dialogs()[0].title).toBe("信任此服务？");
    expect(native.actions()).toEqual(["setServer", "login"]);
    expect(native.log.find((r) => r.action === "setServer")).toMatchObject({ url: OTHER_URL, publicKey: KEY_B, source: "link" });
  });

  test("a link whose fields were edited afterwards is saved as typed", async () => {
    const KEY_C = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules, urlScheme: link(OTHER_URL, KEY_B) });
    await app.waitFor("id:login-key");
    await app.clear("id:login-key");
    await app.type("id:login-key", KEY_C);
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", PASSWORD);
    app.onDialog(() => "信任并继续");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    const sent = native.log.find((r) => r.action === "setServer");
    expect(sent).toMatchObject({ url: OTHER_URL, publicKey: KEY_C });
    expect(Object.keys(sent ?? {})).not.toContain("source");
  });

  test("a pasted link fills both fields", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-server");
    await app.clear("id:login-server");
    await app.type("id:login-server", link(OTHER_URL, KEY_B));
    expect(app.value("id:login-server")).toBe("vpn.example.net");
    expect(app.value("id:login-key")).toBe(KEY_B);
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", PASSWORD);
    app.onDialog(() => "信任并继续");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(native.log.find((r) => r.action === "setServer")).toMatchObject({ url: OTHER_URL, publicKey: KEY_B, source: "link" });
  });

  test("a malformed link is refused with its reason", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules, urlScheme: "dingo://setup?url=x" });
    await app.waitFor("id:login-error");
    expect(native.actions()).toEqual([]);
  });

  test("the camera is asked for only on a tap; what it reads fills the fields", async () => {
    const native = fakeNative();
    native.onScan(() => ({ ok: true, link: link(OTHER_URL, KEY_B) }));
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-scan");
    expect(native.actions()).toEqual([]);
    await app.press("id:login-scan");
    await app.waitFor("id:login-key");
    expect(native.actions()).toEqual(["scanSetupLink"]);
    expect(app.value("id:login-key")).toBe(KEY_B);
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", PASSWORD);
    app.onDialog(() => "信任并继续");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(native.log.find((r) => r.action === "setServer")).toMatchObject({ url: OTHER_URL, publicKey: KEY_B, source: "link" });
  });

  test("a cancelled scan says nothing; an unsupported one degrades gracefully", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor("id:login-scan");
    await app.press("id:login-scan");
    expect(app.shows("id:login-error")).toBe(false);
    native.onScan(() => ({ ok: false, error: "unknown action: scanSetupLink" }));
    await app.press("id:login-scan");
    await app.waitFor("id:login-error");
    expect(app.texts().some((s) => s.includes("Scanning isn't available here"))).toBe(true);
  });

  test("signed in, a link opens the change-service page and waits there", async () => {
    const { app, native } = await signedIn();
    await app.openWithUrl(link(OTHER_URL, KEY_B));
    await app.waitFor("id:service-key");
    expect(app.value("id:service-server")).toBe("vpn.example.net");
    expect(native.actions().filter((a) => a !== "productInfo")).toEqual([]);
    expect(app.shows("id:connect-toggle")).toBe(false);
  });
});

describe("signed in", () => {
  test("overview: state, switch and figures; connecting and disconnecting", async () => {
    const { app, native } = await signedIn();
    expect(app.texts()).toContain("未连接");
    await app.press("id:connect-toggle");
    await app.waitFor("text:已连接");
    await app.press("id:connect-toggle");
    await app.waitFor("text:未连接");
    expect(native.actions()).toEqual(["connect", "disconnect"]);
    expect(app.shows("id:live-card")).toBe(true);
    expect(app.shows("id:traffic-today")).toBe(true);
  });

  test("the system tab bar carries the three tabs, the selected one following the choice", async () => {
    const { app } = await signedIn();
    const bar = () => app.nativeProps("id:tab-bar")?.props as { items: { title: string }[]; selectedIndex: number };
    expect(bar().items.map((i) => i.title)).toEqual(["概览", "流向", "设置"]);
    expect(bar().selectedIndex).toBe(0);
    await app.keyboard.press("mod+3");
    expect(bar().selectedIndex).toBe(2);
  });

  test("the tabs switch, and each keeps its pages", async () => {
    const { app } = await signedIn();
    await app.keyboard.press("mod+2");
    await app.waitFor("id:flow-week");
    expect(app.shows("id:flow-insight")).toBe(true);
    expect(app.texts()).toContain("本周暂无流量");
    await app.press("id:flow-view-month");
    await app.waitFor("id:flow-month");
    await app.keyboard.press("mod+3");
    await app.waitFor("id:settings-version");
    await app.press("id:settings-privacy");
    await app.waitFor("id:privacy-not-sent");
    expect(app.shows("id:privacy-local")).toBe(true);
    expect(app.shows("id:privacy-network")).toBe(true);
    await app.press("id:privacy-link");
    expect(app.openedUrls()).toEqual([PRIVACY_URL]);
    await app.back();
    await app.waitFor("id:settings-version");
    expect(app.texts()).toContain("1.6.1（42）");
  });

  test("flow shows the hours native keeps, and a day opens on its own page", async () => {
    const now = new Date();
    const at = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0).getTime();
    const { app } = await signedIn({ hours: [{ at, uploaded: 1024, downloaded: 3 * 1024 * 1024 }] });
    await app.keyboard.press("mod+2");
    await app.waitFor("id:flow-week");
    expect(app.texts()).toContain("只有按时段汇总的用量会发送给服务实例；连接明细只在本机查看，不会上传。");
    expect(app.shows("id:flow-connections")).toBe(false);
    await app.press("id:flow-view-month");
    const lead = (new Date(now.getFullYear(), now.getMonth(), 1).getDay() + 6) % 7;
    await app.press(`id:flow-day-${lead + now.getDate() - 1}`);
    await app.waitFor("id:day-total");
    expect(app.shows("id:day-hour-0")).toBe(true);
    expect(app.texts()).toContain("只有按时段汇总的用量会发送给服务实例；连接明细只在本机查看，不会上传。");
    expect(app.texts().join("\n")).not.toContain("不记录");
  });

  test("connections native records on the device open the flow view, said to stay on the device", async () => {
    const at = Date.now() - 5000;
    const row = { id: "r1", startedAt: at, endedAt: at + 1000, domain: "example.org", rule: "MATCH", policy: "Proxy", outbound: "node-a", uploaded: 10, downloaded: 2048, count: 1 };
    const { app } = await signedIn({ state: "connected", connectedAt: at, flows: [row] });
    await app.keyboard.press("mod+2");
    await app.waitFor("id:flow-connections");
    expect(app.texts()).toContain("只有按时段汇总的用量会发送给服务实例；下方的连接流向只在本机查看，不会上传。");
    await app.press("id:flow-connections");
    await app.waitFor("id:mobile-connections");
  });

  test("changing the service while signed in: confirmed with its fingerprint, then signs out", async () => {
    const { app, native } = await signedIn();
    native.onDiscover((url) => ({ ok: true, url, key: KEY_B }));
    await app.keyboard.press("mod+3");
    await app.press("id:service-change");
    await app.waitFor("id:service-server");
    await app.type("id:service-server", "vpn.example.net");
    app.onDialog(() => "信任并继续");
    await app.press("id:service-continue");
    await app.waitFor("id:mobile-login");
    expect(app.dialogs()[0].message).toContain("更换服务会退出当前账户并断开连接");
    expect(native.actions()).toEqual(["productInfo", "discoverServer", "setServer"]);
    expect(native.log.find((r) => r.action === "setServer")).toMatchObject({ url: OTHER_URL, publicKey: KEY_B, source: "discovered" });
  });

  test("the service in use is not changed to itself", async () => {
    const { app, native } = await signedIn();
    await app.keyboard.press("mod+3");
    await app.press("id:service-change");
    await app.type("id:service-server", "dingo.example.com");
    await app.press("id:service-continue");
    await app.waitFor("id:service-error");
    expect(app.texts()).toContain("这已是当前使用的服务。");
    expect(native.actions()).not.toContain("setServer");
  });

  test("signing out asks first and lands on the login page", async () => {
    const { app, native } = await signedIn({}, EN);
    await app.keyboard.press("mod+3");
    await app.waitFor("id:settings-logout");
    app.onDialog(() => "Cancel");
    await app.press("id:settings-logout");
    expect(native.actions()).not.toContain("logout");
    app.onDialog(() => "Sign out");
    await app.press("id:settings-logout");
    await app.waitFor("id:mobile-login");
    expect(native.actions()).toContain("logout");
  });

  test("polling stops in the background and reads at once on return", async () => {
    const { app, native } = await signedIn();
    await app.setLifecycle("background");
    const before = native.statusCount();
    await app.wait(5000);
    expect(native.statusCount()).toBe(before);
    await app.setLifecycle("active");
    await app.waitUntil(() => native.statusCount() > before);
  });

  test("English, dark and large text", async () => {
    const { app } = await signedIn({}, { ...EN, colorScheme: "dark", fontScale: 1.6 });
    expect(app.texts()).toContain("Disconnected");
    await app.keyboard.press("mod+3");
    await app.waitFor("id:settings-version");
    expect(app.texts()).toContain("Sign out");
  });

  test("the overview starts right under the system header, without the safe area counted twice", async () => {
    const { app } = await signedIn();
    const live = app.layout("id:live-card");
    const page = app.layout("id:mobile-overview");
    expect(live && page).toBeTruthy();
    // Padding is a few points, not the status bar's 47 on top of the header's own room.
    expect(live!.y - page!.y).toBeLessThan(24);
  });

  test("the sign-in address keeps its room next to a one-line scan button", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, width: 320, height: 568, modules: native.modules });
    await app.waitFor("id:login-scan");
    const field = app.layout("id:login-server");
    const scan = app.layout("id:login-scan");
    expect(field && scan).toBeTruthy();
    expect(scan!.width).toBeLessThan(90);
    expect(field!.width).toBeGreaterThan(150);
    expect(app.texts()).toContain("Scan");
    expect(app.texts().some((s) => s.includes("setup link"))).toBe(false);
  });

  test("an iPad lays the overview out in two columns", async () => {
    const { app } = await signedIn({}, { ...ZH, width: 1024, height: 1366 });
    const live = app.layout("id:live-card");
    const traffic = app.layout("id:overview-traffic");
    expect(live && traffic && traffic.x > live.x + live.width - 1).toBe(true);
  });
});
