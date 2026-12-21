// `nsh test`: the iPhone and iPad client (src/mobile/**), opened headless as iOS. A fake native module stands
// in for `Dingo.request` and records every request; every address, account and key here is synthetic.
// What matters most: nothing of the user's is sent before they know what the service receives and trust it,
// a changed key is never taken quietly, the camera is asked for only on a tap, and polling stops in the background.

import { describe, expect, open, test } from "nsh/test";
import { isLink, normalizeAddress } from "./src/mobile/service";
import { dayHours } from "./src/mobile/Flow";
import { LANGUAGE_PREFERENCES } from "./src/language";
import { SPACE } from "./src/mobile/theme";
import { reachFor } from "./src/ui/controls/base";

// Synthetic Ed25519 public keys (32 bytes each, standard base64) and their SHA-256 fingerprints.
const KEY_A = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const FP_A = "630D CD29 66C4 3366";
const KEY_B = "+//7//v/+//7//v/+//7//v/+//7//v/+//7//v/+/8=";
const FP_B = "D25D EC8A EA68 03B4";

const DEFAULT_URL = "https://dingo.example.com";
const OTHER_URL = "https://vpn.example.net";
const PASSWORD = "correct-horse";
const PRIVACY_URL = "https://github.com/xvvnet/dingo/blob/main/PRIVACY.md";
const DISCLOSED_KEY = "dingo.mobile.disclosed";
const link = (url: string, key: string) => `dingo://setup?url=${encodeURIComponent(url)}&key=${encodeURIComponent(key)}`;

const ZH = { platform: "ios", width: 390, height: 844, locale: "zh-CN", safeArea: { top: 47, bottom: 34, left: 0, right: 0 } } as const;
const SCANNER = { params: { qrScanner: true } };
const EN = { ...ZH, locale: "en-US" } as const;

/** Connections recorded on the device, as native reports them (synthetic). */
const NOW = Date.now();
const ROWS = Array.from({ length: 12 }, (_, i) => ({
  id: `r${i}`,
  startedAt: NOW - 60_000 - i * 1000,
  endedAt: i % 3 === 0 ? 0 : NOW - 5000 - i * 1000,
  domain: `host-${i}.example.org`,
  rule: i % 2 ? "DOMAIN-SUFFIX" : "MATCH",
  policy: i % 2 ? "Proxy" : "Direct",
  outbound: `node-${i % 3}`,
  uploaded: 1000 * i,
  downloaded: 200_000 * (i + 1),
  count: 1,
}));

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
  const request = (req: Record<string, unknown>) => {
    log.push(req);
    switch (req.action) {
      case "discoverServer":
        {
          const answer = discover(String(req.url));
          return answer.ok === true
            ? { kind: "discovery", url: String(answer.url), key: String(answer.key) }
            : { kind: "error", error: String(answer.error ?? "") };
        }
      case "productInfo":
        return { kind: "productInfo", version: "1.6.1", build: "42" };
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
    return { kind: "snapshot", snapshot: wire };
  };
  return {
    wire,
    log,
    onDiscover: (f: (url: string) => Record<string, unknown>) => {
      discover = f;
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

/** A native whose first status is answered late: the launch link arrives before the app knows who is signed in (`open` waits for the answer, so nothing can be sent in between). */
function slowNative(initial: Partial<Wire> = {}, delayMs = 400) {
  const native = fakeNative(initial);
  const inner = native.modules["dingo-native"]["Dingo.request"];
  let first = true;
  return {
    ...native,
    modules: {
      "dingo-native": {
        "Dingo.request": async (req: Record<string, unknown>) => {
          if (req.action === "status" && first) {
            first = false;
            await new Promise((resolve) => setTimeout(resolve, delayMs));
          }
          return inner(req);
        },
      },
    },
  };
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

  test("the sign-in page carries no standing explanation, only the small link", async () => {
    for (const options of [ZH, EN]) {
      const app = await open("./App.tsx", { ...options, modules: fakeNative().modules });
      await app.waitFor("id:login-privacy-link");
      expect(app.shows("id:login-notice")).toBe(false);
      const text = app.texts().join("\n");
      for (const gone of ["处理器架构", "processor architecture", "traffic totals", "不上传设备名称"]) expect(text).not.toContain(gone);
      expect(app.dialogs()).toEqual([]);
    }
  });
});

describe("what signing in sends is told once, before it is sent", () => {
  test("the built-in service: one native alert names what is sent and why; cancelling sends nothing", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, null);
    app.onDialog(() => "Cancel");
    await app.press("id:login-submit");
    expect(app.dialogs()).toHaveLength(1);
    const [alert] = app.dialogs();
    expect(alert.title).toBe("Before you sign in");
    expect(alert.buttons).toEqual(["Cancel", "Privacy Notice", "Agree and sign in"]);
    for (const part of ["dingo.example.com", "email and password", "device's ID", "OS and app version", "processor architecture", "connection state", "traffic totals", "no device name", "live connection list"]) {
      expect(alert.message).toContain(part);
    }
    expect(native.actions()).toEqual([]);
    expect(native.sentPassword()).toBe(false);
    expect(app.storage()[DISCLOSED_KEY]).toBeUndefined();
    expect(app.shows("id:login-submit")).toBe(true);
  });

  test("the notice button opens the full notice and asks again; agreeing remembers the service", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, null);
    const answers = ["隐私声明", "同意并登录"];
    app.onDialog(() => answers.shift() ?? null);
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(app.dialogs()).toHaveLength(2);
    expect(app.dialogs()[1].title).toBe("登录前确认");
    expect(app.openedUrls()).toEqual([PRIVACY_URL]);
    expect(native.actions()).toEqual(["login"]);
    expect(JSON.parse(app.storage()[DISCLOSED_KEY])).toEqual([DEFAULT_URL]);
  });

  test("when the notice cannot open, its address is added to the alert", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, null);
    await app.failOpenUrls("https://github.com/*");
    const answers = ["Privacy Notice", "Cancel"];
    app.onDialog(() => answers.shift() ?? null);
    await app.press("id:login-submit");
    expect(app.dialogs()[0].message).not.toContain("github.com");
    expect(app.dialogs()[1].message).toContain(`${PRIVACY_URL}#dingo-privacy-notice`);
    expect(native.actions()).toEqual([]);
  });

  test("a service already agreed to asks nothing, every time", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules, storage: { [DISCLOSED_KEY]: JSON.stringify([DEFAULT_URL]) } });
    await app.waitFor("id:login-email");
    for (let round = 0; round < 2; round++) {
      await app.type("id:login-email", "me@example.com");
      await app.type("id:login-password", PASSWORD);
      await app.press("id:login-submit");
      await app.waitFor("id:connect-toggle");
      await app.keyboard.press("mod+3");
      app.onDialog(() => "退出登录");
      await app.press("id:settings-logout");
      await app.waitFor("id:mobile-login");
    }
    expect(app.dialogs().map((d) => d.title)).toEqual(["退出登录？", "退出登录？"]);
    expect(native.actions().filter((a) => a === "login")).toHaveLength(2);
  });

  test("signing out and in again does not repeat the alert", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, null);
    app.onDialog(() => "同意并登录");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    await app.keyboard.press("mod+3");
    app.onDialog(() => "退出登录");
    await app.press("id:settings-logout");
    await app.waitFor("id:mobile-login");
    await fillLogin(app, null);
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(app.dialogs().map((d) => d.title)).toEqual(["登录前确认", "退出登录？"]);
  });

  test("a service not trusted yet gets one alert: the trust question with what is sent, never two", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    native.onDiscover((url) => ({ ok: true, url, key: KEY_B }));
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, "vpn.example.net");
    app.onDialog(() => "信任并继续");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(app.dialogs()).toHaveLength(1);
    const [alert] = app.dialogs();
    expect(alert.title).toBe("信任此服务？");
    expect(alert.buttons).toEqual(["取消", "隐私声明", "信任并继续"]);
    for (const part of [FP_B, "vpn.example.net", "处理器架构", "按时段汇总的流量", "不发送设备名称"]) expect(alert.message).toContain(part);
    expect(JSON.parse(app.storage()[DISCLOSED_KEY])).toEqual([OTHER_URL]);
  });

  test("a changed key still gets its warning, with what is sent while that is new", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    await fillLogin(app, null, KEY_B);
    app.onDialog(() => "取消");
    await app.press("id:login-submit");
    expect(app.dialogs()).toHaveLength(1);
    expect(app.dialogs()[0].title).toBe("服务公钥已变更");
    expect(app.dialogs()[0].message).toContain("处理器架构");
    expect(native.actions()).toEqual([]);

    app.onDialog(() => "改用新公钥");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(native.actions()).toEqual(["setServer", "login"]);
  });

  test("a service agreed to before asks only its trust question, without the disclosure again", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    native.onDiscover((url) => ({ ok: true, url, key: KEY_B }));
    const app = await open("./App.tsx", { ...ZH, modules: native.modules, storage: { [DISCLOSED_KEY]: JSON.stringify([OTHER_URL]) } });
    await app.waitFor("id:login-email");
    await fillLogin(app, "vpn.example.net");
    app.onDialog(() => "信任并继续");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    expect(app.dialogs()[0].buttons).toEqual(["取消", "信任并继续"]);
    expect(app.dialogs()[0].message).not.toContain("处理器架构");
  });
});

describe("signing in", () => {
  test("the built-in service is already trusted: no trust question, the credentials go once", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor("id:login-email");
    expect(app.value("id:login-server")).toBe("dingo.example.com");
    await fillLogin(app, null);
    app.onDialog(() => "同意并登录");
    await app.press("id:login-submit");
    await app.waitFor("id:connect-toggle");
    // No trust question for a service already in use: only the one-time disclosure.
    expect(app.dialogs().map((d) => d.title)).toEqual(["登录前确认"]);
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
    expect(app.dialogs()[0].message).toContain("邮箱和密码会发送给它");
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
    app.onDialog(() => "同意并登录");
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
    const app = await open("./Mobile.tsx", { host: SCANNER, ...ZH, modules: native.modules });
    await app.waitFor("id:login-scan");
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    expect(app.nativeProps("id:login-qr-scanner")?.name).toBe("dingo.qr-scanner");
    expect(app.layout("id:login-qr-scanner")!.width).toBeGreaterThan(200);
    expect(app.layout("id:login-qr-scanner")!.height).toBeGreaterThan(200);
    await app.nativeEvent("id:login-qr-scanner", "scan", { link: link(OTHER_URL, KEY_B) });
    await app.waitFor("id:login-key");
    expect(native.actions()).toEqual([]);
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
    const app = await open("./Mobile.tsx", { host: SCANNER, ...EN, modules: native.modules });
    await app.waitFor("id:login-scan");
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    await app.press("id:scan-cancel");
    expect(app.shows("id:login-error")).toBe(false);
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    await app.nativeEvent("id:login-qr-scanner", "error", { reason: "unavailable" });
    await app.waitFor("id:login-error");
    expect(app.texts().some((s) => s.includes("Scanning isn't available here"))).toBe(true);
    expect(native.actions()).toEqual([]);
  });

  test("camera permission denial leaves manual setup available", async () => {
    const native = fakeNative();
    const app = await open("./Mobile.tsx", { ...EN, host: SCANNER, modules: native.modules });
    await app.waitFor("id:login-scan");
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    await app.nativeEvent("id:login-qr-scanner", "error", { reason: "permission" });
    await app.waitFor("id:login-error");
    expect(app.texts()).toContain("Allow camera access for Dingo in iOS Settings or paste the setup link.");
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
    await app.clear("id:login-server");
    await app.type("id:login-server", link(OTHER_URL, KEY_B));
    expect(app.value("id:login-key")).toBe(KEY_B);
    expect(native.actions()).toEqual([]);
  });

  test("changing service keeps scanning after an unrelated QR code and waits for confirmation", async () => {
    const { app, native } = await signedIn({}, { ...EN, host: SCANNER });
    await app.keyboard.press("mod+3");
    await app.press("id:service-change");
    await app.waitFor("id:service-scan");
    await app.press("id:service-scan");
    await app.waitFor("id:service-qr-scanner");
    await app.nativeEvent("id:service-qr-scanner", "invalid", null);
    expect(app.texts()).toContain("Scan the setup QR code shown by your Dingo server.");
    await app.nativeEvent("id:service-qr-scanner", "scan", { link: link(OTHER_URL, KEY_B) });
    await app.waitFor("id:service-key");
    expect(app.value("id:service-server")).toBe("vpn.example.net");
    expect(app.value("id:service-key")).toBe(KEY_B);
    expect(native.actions()).toEqual(["productInfo"]);
  });

  test("a host without the scanner offers manual setup", async () => {
    const app = await open("./App.tsx", { ...EN, modules: fakeNative().modules });
    await app.waitFor("id:login-scan");
    await app.press("id:login-scan");
    await app.waitFor("id:login-error");
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
  });

  test("a link that arrives while the scanner is open closes it and fills the fields", async () => {
    const native = fakeNative();
    const app = await open("./Mobile.tsx", { host: SCANNER, ...ZH, modules: native.modules });
    await app.waitFor("id:login-scan");
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    await app.openWithUrl(link(OTHER_URL, KEY_B));
    await app.waitFor("id:login-key");
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
    expect(app.value("id:login-server")).toBe("vpn.example.net");
    expect(app.value("id:login-key")).toBe(KEY_B);
    expect(native.actions()).toEqual([]);
  });

  test("backgrounding closes the scanner, but a permission prompt does not", async () => {
    const app = await open("./App.tsx", { ...EN, host: SCANNER, modules: fakeNative().modules });
    await app.waitFor("id:login-scan");
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    await app.setLifecycle("inactive");
    expect(app.shows("id:login-qr-scanner")).toBe(true);
    await app.setLifecycle("background");
    await app.setLifecycle("active");
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
    expect(app.shows("id:login-error")).toBe(false);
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

describe("setup links before the first status", () => {
  const selected = (app: Awaited<ReturnType<typeof open>>) => (app.nativeProps("id:tab-bar")?.props as { selectedIndex: number }).selectedIndex;

  test("a cold-start link waits for the restored account, then opens the change-service page once", async () => {
    const native = slowNative({ account: "me@example.com", revision: 3 });
    const app = await open("./Mobile.tsx", { ...EN, modules: native.modules, urlScheme: link(OTHER_URL, KEY_B) });
    await app.waitFor("id:service-key");
    expect(app.value("id:service-server")).toBe("vpn.example.net");
    expect(app.value("id:service-key")).toBe(KEY_B);
    expect(selected(app)).toBe(2);
    expect(native.actions().filter((a) => a !== "productInfo")).toEqual([]);
    // Consumed: leaving the page and polling on does not bring it back.
    await app.keyboard.press("mod+1");
    await app.wait(5000);
    expect(selected(app)).toBe(0);
    await app.setLifecycle("background");
    await app.setLifecycle("active");
    await app.wait(3000);
    expect(selected(app)).toBe(0);
  });

  test("the offer does not outlive its page: signing out later shows the plain login", async () => {
    const native = slowNative({ account: "me@example.com", revision: 3 });
    const app = await open("./Mobile.tsx", { ...EN, modules: native.modules, urlScheme: link(OTHER_URL, KEY_B) });
    await app.waitFor("id:service-key");
    await app.keyboard.press("mod+3");
    await app.waitFor("id:settings-logout");
    app.onDialog(() => "Sign out");
    await app.press("id:settings-logout");
    await app.waitFor("id:mobile-login");
    expect(app.value("id:login-server")).not.toBe("vpn.example.net");
    expect(app.shows("id:login-key")).toBe(false);
  });

  test("a cold-start link with nobody signed in fills the login page", async () => {
    const native = slowNative();
    const app = await open("./Mobile.tsx", { ...EN, modules: native.modules, urlScheme: link(OTHER_URL, KEY_B) });
    await app.waitFor("id:login-key");
    expect(app.value("id:login-server")).toBe("vpn.example.net");
    expect(app.value("id:login-key")).toBe(KEY_B);
    expect(native.actions()).toEqual([]);
  });

  test("of a launch link and a second one right after it, the last one is used (signed in)", async () => {
    const native = slowNative({ account: "me@example.com", revision: 3 });
    const app = await open("./Mobile.tsx", { ...EN, modules: native.modules, urlScheme: link(OTHER_URL, KEY_B) });
    await app.openWithUrl(link("https://third.example.org", KEY_A));
    await app.waitFor("id:service-key");
    expect(app.value("id:service-server")).toBe("third.example.org");
    expect(app.value("id:service-key")).toBe(KEY_A);
    expect(native.actions().filter((a) => a !== "productInfo")).toEqual([]);
  });

  test("of a launch link and a second one right after it, the last one is used (signed out)", async () => {
    const native = slowNative();
    const app = await open("./Mobile.tsx", { ...EN, modules: native.modules, urlScheme: link(OTHER_URL, KEY_B) });
    await app.openWithUrl(link("https://third.example.org", KEY_A));
    await app.waitFor("id:login-key");
    expect(app.value("id:login-server")).toBe("third.example.org");
    expect(app.value("id:login-key")).toBe(KEY_A);
    expect(native.actions()).toEqual([]);
  });

  test("a warm link, and another after switching away and back, each open the page and apply nothing", async () => {
    const { app, native } = await signedIn({}, EN);
    await app.openWithUrl(link(OTHER_URL, KEY_B));
    await app.waitFor("id:service-key");
    expect(app.value("id:service-server")).toBe("vpn.example.net");
    await app.keyboard.press("mod+1");
    await app.setLifecycle("background");
    await app.setLifecycle("active");
    await app.wait(3000);
    expect(selected(app)).toBe(0);
    await app.openWithUrl(link("https://third.example.org", KEY_A));
    await app.waitUntil(() => selected(app) === 2);
    await app.waitFor("id:service-key");
    expect(app.value("id:service-server")).toBe("third.example.org");
    expect(native.actions().filter((a) => a !== "productInfo")).toEqual([]);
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
    expect(app.texts()).toContain("1.6.1（42）");
  });

  test("settings opens the public notice at once: no page of its own, the address shown if it cannot open", async () => {
    const { app } = await signedIn({}, EN);
    await app.keyboard.press("mod+3");
    await app.waitFor("id:settings-privacy");
    expect(app.accessibility("id:settings-privacy")?.label).toContain("Privacy Notice");
    await app.press("id:settings-privacy");
    expect(app.openedUrls()).toEqual([`${PRIVACY_URL}#dingo-privacy-notice`]);
    expect(app.shows("id:settings-privacy-url")).toBe(false);
    expect(app.shows("id:page-privacy")).toBe(false);
    expect(app.shows("id:settings-version")).toBe(true);
    await app.failOpenUrls("https://github.com/*");
    await app.press("id:settings-privacy");
    await app.waitFor("id:settings-privacy-url");
    expect(app.texts()).toContain(`${PRIVACY_URL}#dingo-privacy-notice`);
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

  test("large text puts the service's fingerprint under its address, whole and left in the window", async () => {
    const LONG = "https://a-rather-long-subdomain.example-service-provider.example.org";
    const cases: { platform: "ios"; width: number; height: number; locale: string; safeArea: object; fontScale?: number }[] = [
      { ...ZH, fontScale: 1.35 },
      { ...ZH, fontScale: 1.65 },
      { ...EN, fontScale: 1.65 },
      { ...EN, width: 320, height: 568, fontScale: 1.65 },
      { ...EN, width: 320, height: 568 },
      { ...ZH },
    ];
    for (const options of cases) {
      const { app } = await signedIn({ serverUrl: LONG }, options);
      await app.keyboard.press("mod+3");
      await app.waitFor("id:service-fingerprint");
      // Settings: the label is a line of words, not a column of characters, with its fingerprint under it when the text is large.
      const label = app.layout("id:service-fingerprint-label")!;
      const value = app.layout("id:service-fingerprint-value")!;
      expect(label.width).toBeGreaterThan(Math.min(60, options.width / 4));
      expect(label.height).toBeLessThan(2 * 28 * (options.fontScale ?? 1));
      expect(value.x + value.width).toBeLessThanOrEqual(options.width + 0.5);
      if ((options.fontScale ?? 1) > 1.3) expect(value.y).toBeGreaterThanOrEqual(label.y + label.height - 0.5);
      expect(app.texts()).toContain(FP_A);
      // The change-service page: the address has the row to itself and the fingerprint is under it, at any text size.
      await app.press("id:service-change");
      await app.waitFor("id:service-current");
      const url = app.layout("id:service-current-label")!;
      const fp = app.layout("id:service-current-value")!;
      expect(url.width).toBeGreaterThan(options.width * 0.6);
      expect(fp.y).toBeGreaterThanOrEqual(url.y + url.height - 0.5);
      expect(fp.x).toBeLessThanOrEqual(url.x + 0.5);
      expect(fp.x + fp.width).toBeLessThanOrEqual(options.width + 0.5);
      expect(fp.width).toBeGreaterThan(options.width * 0.4);
      expect(app.texts()).toContain(FP_A);
      expect(app.texts()).toContain(LONG.replace("https://", ""));
      // Still reachable: the field below and the button are on a page that scrolls to them.
      expect(app.layout("id:service-server")).toBeTruthy();
      expect(app.layout("id:service-continue")).toBeTruthy();
    }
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

  test("fast traffic reads only run on the active overview", async () => {
    const native = fakeNative({ account: "me@example.com", state: "connected", connectedAt: 1 });
    let reads = 0;
    const traffic = () => {
      reads++;
      return null;
    };
    const modules = { "dingo-native": { ...native.modules["dingo-native"], "Dingo.traffic": traffic } };
    const app = await open("./App.tsx", { ...ZH, modules, clock: {} });
    await app.waitUntil(() => reads > 0);
    await app.keyboard.press("mod+3");
    await app.waitFor("id:settings-version");
    const inSettings = reads;
    await app.wait(1100);
    expect(reads).toBe(inSettings);
    await app.keyboard.press("mod+1");
    await app.waitUntil(() => reads > inSettings);
    await app.setLifecycle("background");
    const stopped = reads;
    await app.wait(1100);
    expect(reads).toBe(stopped);
    await app.setLifecycle("active");
    await app.waitUntil(() => reads > stopped);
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

describe("floating tab bar", () => {
  const SHORT = { ...ZH, height: 520 } as const;

  test("the pages run beneath the bar and end their content a fixed margin above it, tab by tab", async () => {
    const { app } = await signedIn({}, SHORT);
    const bar = app.layout("id:tab-bar")!;
    expect(bar.y + bar.height).toBe(520);
    // The page is as tall as the window: its content shows through the glass while it scrolls.
    expect(app.layout("id:pane-overview")!.height).toBe(520);
    const lastRows = [
      { key: "1", page: "mobile-overview", last: "traffic-month" },
      { key: "2", page: "mobile-flow", last: "flow-total-month" },
      { key: "3", page: "mobile-settings", last: "settings-logout" },
    ];
    for (const { key, page, last } of lastRows) {
      await app.keyboard.press(`mod+${key}`);
      await app.waitFor(`id:${last}`);
      expect(app.layout(`id:pane-${page.replace("mobile-", "")}`)!.height).toBe(520);
      await app.scroll(`id:${page}`, 5000);
      const row = app.layout(`id:${last}`)!;
      // Scrolled to the end, the last row stands clear of the bar by the page's own bottom margin.
      expect(Math.abs(bar.y - (row.y + row.height) - SPACE.section)).toBeLessThan(1);
    }
  });

  test("a pushed page and the connection list keep clear of the bar as well", async () => {
    const native = fakeNative({ account: "me@example.com", revision: 3, flows: ROWS } as Partial<Wire>);
    const app = await open("./App.tsx", { ...SHORT, modules: native.modules });
    await app.waitFor("id:connect-toggle");
    await app.keyboard.press("mod+2");
    await app.press("id:flow-connections");
    await app.waitFor("id:mobile-connections");
    await app.scroll("id:mobile-connections", 20000);
    const bar = app.layout("id:tab-bar")!;
    const rows = [...Array(12).keys()].map((i) => app.layout(`id:flow-row-r${i}`)).filter((b) => b && b.y > 0);
    const last = rows.reduce((a, b) => (a!.y > b!.y ? a : b))!;
    expect(last.y + last.height).toBeLessThanOrEqual(bar.y);
  });

  test("the login page, before any tabs, adds no room for a bar", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...SHORT, modules: native.modules });
    await app.waitFor("id:login-submit");
    expect(app.shows("id:tab-bar")).toBe(false);
    const submit = app.layout("id:login-submit")!;
    expect(submit.y + submit.height).toBeLessThanOrEqual(520);
  });

  test("a window resized again and again moves the bar and nothing else: no tab or page is mounted anew", async () => {
    const { app } = await signedIn({}, { ...ZH, width: 1024, height: 360 });
    // Scrolled to the end, the range control is clear of the bar (before that, the glass would cover it).
    await app.scroll("id:mobile-overview", 5000);
    await app.press("id:wave-range-5m");
    expect(app.layout("id:live-card")!.y).toBeLessThan(0);
    const props = () => JSON.stringify(app.nativeProps("id:tab-bar")?.props);
    const first = props();
    const sel = () => app.accessibility("id:wave-range-5m")?.selected;
    expect(sel()).toBe(true);
    const before = app.workCounts().ops;
    const widths = [1000, 985, 970, 955, 940, 925, 910, 895, 880, 865, 850, 835, 820, 805, 790];
    for (const [i, width] of widths.entries()) {
      await app.setViewport(width, 360 - (i % 3));
      const bar = app.layout("id:tab-bar")!;
      const layer = app.layout("id:tab-bar-layer")!;
      // Always the window's width, at its foot, the same height, with the same items.
      expect(bar.width).toBe(width);
      expect(bar.y + bar.height).toBe(360 - (i % 3));
      expect(layer.height).toBe(bar.height);
      expect(props()).toBe(first);
      expect(app.shows("id:tab-bar")).toBe(true);
    }
    // The pages kept their state (a page mounted anew would have started at 1 min, at the top).
    expect(sel()).toBe(true);
    expect(app.layout("id:live-card")!.y).toBeLessThan(0);
    // And JS did only what a layout change asks (a handful of reads of the new size per step), no mounting.
    expect(app.workCounts().ops - before).toBeLessThan(widths.length * 40);
  });

  test("a change of the app's language relabels the overview's range segments in place: names follow, the selection stays, none is mounted again", async () => {
    const { app } = await signedIn({}, { ...EN, colorScheme: "light" });
    expect(app.accessibility("id:wave-range-5m")?.label).toBe("5 min");
    await app.press("id:wave-range-5m");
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
      // The chosen range is the same chosen one: its segment was relabeled, not made again.
      expect(app.accessibility("id:wave-range-5m")?.selected).toBe(true);
      expect(app.accessibility("id:wave-range-1m")?.selected).toBe(false);
    }
    // Measured: 294 mount items for each of the three changes with the segments kept, 328 when each change made the three again (the rest is the page's other words).
    for (const n of mounted) expect(n).toBeLessThan(310);
  });

  test("a window crossing the overview's one- and two-column breakpoint keeps its range, place and bar", async () => {
    const { app } = await signedIn({}, { ...ZH, width: 1024, height: 360 });
    const selected = () => app.accessibility("id:wave-range-5m")?.selected;
    const top = app.layout("id:live-card")!.y;
    // Expose the range control, choose 5 minutes, then step back to partway up the page (neither top nor end).
    await app.scroll("id:mobile-overview", 5000);
    await app.press("id:wave-range-5m");
    expect(selected()).toBe(true);
    await app.scroll("id:mobile-overview", -74);
    const maxOffset = (barHeight: number) => top + app.layout("id:overview-columns")!.height + SPACE.section + barHeight - 360;
    const offset = () => top - app.layout("id:live-card")!.y;
    expect(offset()).toBeGreaterThan(20);
    expect(offset()).toBeLessThan(maxOffset(app.layout("id:tab-bar")!.height) - 10);
    const tab = () => app.nativeProps("id:tab-bar")?.props as { items: { title: string }[]; selectedIndex: number };
    const items = JSON.stringify(tab().items);
    expect(tab().selectedIndex).toBe(0);
    // 711/712 puts the overview's actual content width (the window less its 16pt side insets) just below/at 680.
    const widths = [1024, 711, 712, 320, 744, 711, 712, 320];
    let stacked = false;
    let sideBySide = false;
    for (const width of widths) {
      await app.setViewport(width, 360);
      const bar = app.layout("id:tab-bar")!;
      expect(app.shows("id:tab-bar")).toBe(true);
      expect(bar.width).toBe(width);
      expect(bar.y + bar.height).toBe(360);
      expect(app.layout("id:tab-bar-layer")!.height).toBe(bar.height);
      expect(JSON.stringify(tab().items)).toBe(items);
      expect(tab().selectedIndex).toBe(0);
      expect(selected()).toBe(true);
      const live = app.layout("id:live-card")!;
      const traffic = app.layout("id:overview-traffic")!;
      if (Math.min(980, width - 2 * SPACE.page) >= 680) {
        expect(traffic.x).toBeGreaterThanOrEqual(live.x + live.width - 0.5);
        sideBySide = true;
      } else {
        expect(traffic.y).toBeGreaterThanOrEqual(live.y + live.height - 0.5);
        stacked = true;
      }
      // Still partway down the page: not snapped to the top, nor to the end of the content.
      expect(offset()).toBeGreaterThan(20);
      expect(offset()).toBeLessThan(maxOffset(bar.height) - 10);
    }
    expect(stacked).toBe(true);
    expect(sideBySide).toBe(true);
    // At the narrow end the last row scrolls clear of the floating bar.
    expect(widths[widths.length - 1]).toBe(320);
    await app.scroll("id:mobile-overview", 5000);
    const bar = app.layout("id:tab-bar")!;
    const last = app.layout("id:traffic-month")!;
    expect(app.shows("id:traffic-month")).toBe(true);
    expect(last.y + last.height).toBeLessThanOrEqual(bar.y);
    expect(Math.abs(bar.y - (last.y + last.height) - SPACE.section)).toBeLessThan(1);
    expect(selected()).toBe(true);
    expect(JSON.stringify(tab().items)).toBe(items);
    expect(tab().selectedIndex).toBe(0);
  });
});

describe("the live card follows the appearance", () => {
  const ink = (app: Awaited<ReturnType<typeof open>>, text: string) => app.spanStyle(`text:${text}`).color;

  test("light: a light card with dark text; dark: the glass with light text", async () => {
    const light = await signedIn({ state: "connected", connectedAt: Date.now() - 5000 }, { ...EN, colorScheme: "light" });
    expect(light.app.viewStyle("id:live-card")?.backgroundColor).toBe("#ffffffff");
    expect(ink(light.app, "Connected")).toBe("#1d1d1fff");
    const dark = await signedIn({ state: "connected", connectedAt: Date.now() - 5000 }, { ...EN, colorScheme: "dark" });
    expect(dark.app.viewStyle("id:live-card")?.backgroundColor).toBe("#1e1b1fff");
    expect(ink(dark.app, "Connected")).toBe("#ffffffeb");
  });

  test("every text on the card is dark on light and light on dark: none keeps the other appearance's colour", async () => {
    const luminance = (hex: string) => {
      const n = parseInt(hex.slice(1, 7), 16);
      return (0.299 * ((n >> 16) & 255) + 0.587 * ((n >> 8) & 255) + 0.114 * (n & 255)) / 255;
    };
    for (const scheme of ["light", "dark"] as const) {
      const { app } = await signedIn({ state: "connected", connectedAt: Date.now() - 5000, uploaded: 5000, downloaded: 9000 }, { ...EN, colorScheme: scheme });
      for (const text of ["Connected", "Peak", "00:05"]) {
        const color = ink(app, text);
        expect(color).toBeTruthy();
        // Light: ink below the card's mid-tone. Dark: ink above it.
        const l = luminance(color!);
        if (scheme === "light") expect(l).toBeLessThan(0.6);
        else expect(l).toBeGreaterThan(0.6);
      }
    }
  });

  test("changing the system appearance while the page is open re-colours the card at once", async () => {
    const { app } = await signedIn({}, { ...EN, colorScheme: "light" });
    expect(app.viewStyle("id:live-card")?.backgroundColor).toBe("#ffffffff");
    await app.setColorScheme("dark");
    await app.waitUntil(() => app.viewStyle("id:live-card")?.backgroundColor === "#1e1b1fff");
    await app.setColorScheme("light");
    await app.waitUntil(() => app.viewStyle("id:live-card")?.backgroundColor === "#ffffffff");
  });

  test("the time range control reads in both appearances: its track is a visible fill and its choice is bold", async () => {
    for (const scheme of ["light", "dark"] as const) {
      const { app } = await signedIn({}, { ...EN, colorScheme: scheme });
      const track = app.viewStyle("id:wave-range")?.backgroundColor;
      // The neutral fill the system's controls use: light grey on white, a stronger one on the dark card.
      expect(track).toBe(scheme === "light" ? "#7676801f" : "#7676804d");
      expect(app.spanStyle("text:1 min").fontWeight).toBe(600);
      expect(app.spanStyle("text:5 min").fontWeight).not.toBe(600);
      expect(app.spanStyle("text:1 min").color).toBe(scheme === "light" ? "#000000ff" : "#ffffffff");
      await app.press("id:wave-range-5m");
      expect(app.spanStyle("text:5 min").fontWeight).toBe(600);
      expect(app.spanStyle("text:1 min").fontWeight).not.toBe(600);
    }
  });
});

describe("language choice", () => {
  const state = (app: Awaited<ReturnType<typeof open>>, id: string) => app.accessibility(`id:language-picker-${id}`)?.checked;

  test("a native radio group: the checked one says so, and a press applies and keeps it", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor("id:language-picker");
    expect(app.accessibility("id:language-picker")?.label).toBe("Language");
    expect([state(app, "system"), state(app, "zh"), state(app, "en")]).toEqual(["true", "false", "false"]);
    for (const text of ["System", "简体中文", "English"]) expect(app.texts()).toContain(text);
    await app.press("id:language-picker-zh");
    await app.waitFor("text:登录");
    expect([state(app, "system"), state(app, "zh"), state(app, "en")]).toEqual(["false", "true", "false"]);
    await app.waitUntil(() => app.storage()["dingo.language"] === "zh");
    // The checked one is also drawn as such, not only said: its check mark (an icon, not a character) is on screen.
    expect(["system", "zh", "en"].filter((id) => app.shows(`id:language-dot-${id}`))).toEqual(["zh"]);
    expect(app.texts().filter((s) => s === "✓")).toHaveLength(0);
  });

  test("settings has one row with the current choice on its right; it opens a list of every language", async () => {
    const { app } = await signedIn({}, EN);
    await app.keyboard.press("mod+3");
    await app.waitFor("id:settings-language");
    // One line, not the choices in place: the value is on the row, the list is a page away.
    expect(app.shows("id:language-picker")).toBe(false);
    expect(app.accessibility("id:settings-language")?.label).toBe("Language, System");
    expect(app.texts()).toContain("System");
    const row = app.layout("id:settings-language")!;
    expect(row.height).toBeGreaterThanOrEqual(44);
    expect(row.height).toBeLessThan(60);
    await app.press("id:settings-language");
    await app.waitFor("id:language-picker");
    expect(app.accessibility("id:language-picker")?.label).toBe("Language");
    // The list is whatever the language module has: a language added there appears here with no other change.
    for (const id of LANGUAGE_PREFERENCES) expect(app.shows(`id:language-picker-${id}`)).toBe(true);
    expect(state(app, "system")).toBe("true");
    await app.press("id:language-picker-zh");
    await app.waitUntil(() => app.accessibility("id:language-picker")?.label === "语言");
    expect(state(app, "zh")).toBe("true");
    expect(state(app, "system")).toBe("false");
    await app.waitUntil(() => app.storage()["dingo.language"] === "zh");
    // The checked row is drawn as such, not only said: with a check icon, and no typed `✓`.
    expect(LANGUAGE_PREFERENCES.filter((id) => app.shows(`id:language-check-${id}`))).toEqual(["zh"]);
    expect(app.texts().filter((t) => t === "✓")).toHaveLength(0);
    await app.back();
    await app.waitFor("id:settings-language");
    expect(app.accessibility("id:settings-language")?.label).toBe("语言, 简体中文");
    expect(app.texts()).toContain("简体中文");
  });

  test("the list's rows are touch-sized and each fits its window", async () => {
    const cases: { width: number; height: number; fontScale?: number }[] = [
      { width: 320, height: 568 },
      { width: 390, height: 844, fontScale: 1.6 },
      { width: 1024, height: 1366 },
    ];
    for (const size of cases) {
      const options = { ...EN, ...size };
      const { app } = await signedIn({}, options);
      await app.keyboard.press("mod+3");
      await app.waitFor("id:settings-language");
      await app.press("id:settings-language");
      await app.waitFor("id:language-picker-en");
      for (const id of LANGUAGE_PREFERENCES) {
        const b = app.layout(`id:language-picker-${id}`)!;
        expect(b.height).toBeGreaterThanOrEqual(44);
        expect(b.x).toBeGreaterThanOrEqual(0);
        expect(b.x + b.width).toBeLessThanOrEqual(options.width + 0.5);
      }
    }
  });

  test("a narrow window or large text stacks the choices as rows that each fit", async () => {
    for (const options of [{ ...EN, width: 320, height: 568 }, { ...EN, fontScale: 1.6 }]) {
      const app = await open("./App.tsx", { ...options, modules: fakeNative().modules });
      await app.waitFor("id:language-picker-en");
      const boxes = ["system", "zh", "en"].map((id) => app.layout(`id:language-picker-${id}`)!);
      expect(boxes.every(Boolean)).toBe(true);
      expect(boxes[0].y).toBeLessThan(boxes[1].y);
      expect(boxes[1].y).toBeLessThan(boxes[2].y);
      for (const b of boxes) {
        expect(b.height).toBeGreaterThanOrEqual(44);
        expect(b.x + b.width).toBeLessThanOrEqual(options.width + 0.5);
      }
    }
  });

  test("a wide window lays them out as three equal cells", async () => {
    const app = await open("./App.tsx", { ...EN, width: 744, height: 1133, modules: fakeNative().modules });
    await app.waitFor("id:language-picker-en");
    const boxes = ["system", "zh", "en"].map((id) => app.layout(`id:language-picker-${id}`)!);
    expect(new Set(boxes.map((b) => b.y)).size).toBe(1);
    expect(Math.abs(boxes[0].width - boxes[2].width)).toBeLessThan(1);
    expect(boxes[0].width).toBeGreaterThanOrEqual(100);
  });
});

describe("sign-in and settings layout", () => {
  const SIZES = [
    { name: "iPad mini portrait", width: 744, height: 1133 },
    { name: "iPad mini landscape", width: 1133, height: 744 },
    { name: "iPad mini split, narrow", width: 320, height: 1133 },
    { name: "iPad mini split, middle", width: 507, height: 744 },
    { name: "small phone", width: 320, height: 568 },
  ] as const;

  test("the sign-in page's fields, buttons and choices reach a finger's size (44 on iOS, 48 on Android), also with large text", async () => {
    for (const [platform, least] of [["ios", 44], ["android", 48]] as const) {
      for (const fontScale of [1, 1.6]) {
        const app = await open("./App.tsx", { ...EN, platform, fontScale, width: 390, height: 844, modules: fakeNative().modules });
        await app.waitFor("id:login-submit");
        const at = `${platform} at ${fontScale}x`;
        // What is pressed or typed into is a finger high, and grows with the text rather than clipping it.
        for (const id of ["login-server", "login-email", "login-password", "login-submit", "language-picker-system", "language-picker-zh", "language-picker-en"]) {
          const b = app.layout(`id:${id}`)!;
          expect(b.height >= least ? "ok" : `${at}: ${id} is ${b.height} high`).toBe("ok");
          expect(b.hidden || b.clipped).toBe(false);
        }
        // A capsule or a link is smaller than a finger and asks for a press area that reaches past it, up and down; sideways
        // it is a finger wide itself.
        for (const id of ["login-scan", "login-key-toggle"]) {
          const b = app.layout(`id:${id}`)!;
          expect(b.width >= least ? "ok" : `${at}: ${id} is ${b.width} wide`).toBe("ok");
          expect(b.height + 2 * reachFor(b.height, least) >= least ? "ok" : `${at}: ${id} reaches too little`).toBe("ok");
        }
        // Nothing is clipped by a larger text size: the field keeps its label and the page its last choice on screen.
        expect(app.layout("id:language-picker-en")!.clipped).toBe(false);
      }
    }
  });

  test("the connect switch is the shared switch: 51 by 31 on the phone, and a press area that reaches a finger's size", async () => {
    for (const [platform, least] of [["ios", 44], ["android", 48]] as const) {
      const { app } = await signedIn({}, { ...EN, platform, width: 390, height: 844 });
      const b = app.layout("id:connect-toggle")!;
      expect([b.width, b.height]).toEqual([51, 31]);
      expect(b.height + 2 * reachFor(b.height, least) >= least ? "ok" : `${platform}: ${b.height} high reaches too little`).toBe("ok");
      expect(app.accessibility("id:connect-toggle")).toMatchObject({ role: "switch" });
    }
  });

  test("the sign-in column stays centered and readable at every window, nothing wider than the window", async () => {
    for (const size of SIZES) {
      const app = await open("./App.tsx", { ...EN, width: size.width, height: size.height, modules: fakeNative().modules });
      await app.waitFor("id:login-submit");
      const boxes = ["login-server", "login-email", "login-password", "login-submit", "language-picker", "login-privacy-link"].map((id) => ({ id, box: app.layout(`id:${id}`)! }));
      for (const { id, box } of boxes) {
        expect(box).toBeTruthy();
        expect(box.x).toBeGreaterThanOrEqual(0);
        expect(box.x + box.width).toBeLessThanOrEqual(size.width + 0.5);
      }
      const submit = boxes.find((b) => b.id === "login-submit")!.box;
      expect(submit.width).toBeLessThanOrEqual(480);
      // Centered: the same room on both sides.
      expect(Math.abs(submit.x - (size.width - submit.x - submit.width))).toBeLessThan(2);
      expect(submit.x).toBeGreaterThanOrEqual(16);
    }
  });

  test("with the keyboard up on a small screen the fields stay above it", async () => {
    const app = await open("./App.tsx", { ...EN, width: 320, height: 568, modules: fakeNative().modules });
    await app.waitFor("id:login-email");
    await app.setKeyboardHeight(260);
    const email = app.layout("id:login-email")!;
    const password = app.layout("id:login-password")!;
    expect(email.y + email.height).toBeLessThanOrEqual(568 - 260);
    expect(password.y + password.height).toBeLessThanOrEqual(568 - 260);
    await app.setKeyboardHeight(0);
  });

  test("settings keeps a centered column on an iPad and every row on screen at a narrow window", async () => {
    for (const size of SIZES) {
      const { app } = await signedIn({}, { ...EN, width: size.width, height: size.height });
      await app.keyboard.press("mod+3");
      await app.waitFor("id:settings-version");
      for (const id of ["settings-account", "settings-privacy", "settings-version", "settings-logout", "settings-language"]) {
        const box = app.layout(`id:${id}`)!;
        expect(box).toBeTruthy();
        expect(box.x).toBeGreaterThanOrEqual(0);
        expect(box.x + box.width).toBeLessThanOrEqual(size.width + 0.5);
      }
    }
  });
});
