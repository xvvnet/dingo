// `nsh test`: choosing the service. Setup links (pasted, or opened from the system at launch or while the app runs)
// and an address and key typed in are checked, shown with the key's fingerprint, and saved only once the user
// confirms; switching while signed in says it signs out. Chinese and English. A fake native module stands in for
// `Dingo.request`; every address and key is synthetic. Needs `"schemes": ["dingo"]` in nsh.json for opened links.

import { describe, expect, open, test } from "nsh/test";
import { checkKey, checkUrl, fingerprint, fullFingerprint, parseLink } from "./src/setup";

// Synthetic Ed25519 public keys (32 bytes each, standard base64) and their SHA-256 fingerprints.
const KEY_A = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const FP_A = "630D CD29 66C4 3366";
const KEY_B = "+//7//v/+//7//v/+//7//v/+//7//v/+//7//v/+/8=";
const FP_B = "D25D EC8A EA68 03B4";
const FULL_FP_B = "D25D EC8A EA68 03B4 2C7F E918 4FA2 7A5E 3C09 2DCA 0346 664F BD86 D1E2 AD04 1FF5";
const KEY_C = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

const link = (url: string, key: string) => `dingo://setup?url=${encodeURIComponent(url)}&key=${encodeURIComponent(key)}`;

const SEL = {
  link: "id:setup-link",
  url: "id:setup-url",
  key: "id:setup-key",
  next: "id:setup-continue",
  mode: "id:setup-mode",
  error: "id:setup-error",
  confirm: "id:setup-confirm",
  cancel: "id:setup-cancel",
  confirmUrl: "id:setup-confirm-url",
  confirmFp: "id:setup-confirm-fingerprint",
  reset: "id:setup-reset",
  email: "id:login-email",
  password: "id:login-password",
  loginServer: "id:login-server",
  power: "id:connect-toggle",
  openSettings: "id:open-settings",
  back: "id:settings-back",
  serviceChange: "id:service-change",
  serviceReset: "id:service-reset",
} as const;

interface Wire extends Record<string, unknown> {
  configured: boolean;
  account: string | null;
  serverUrl: string;
  serverKey: string;
  hasDefaultServer: boolean;
  isCustomServer: boolean;
}

const DEFAULT = { url: "https://dingo.example.com", key: KEY_A };

/** Speaks native's typed props: setServer and resetServer sign out when the service actually changes. */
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
    serverUrl: DEFAULT.url,
    serverKey: DEFAULT.key,
    hasDefaultServer: true,
    isCustomServer: false,
    ...initial,
  };
  const log: Record<string, unknown>[] = [];
  let failSet: string | null = null;
  // What `discoverServer` answers: a reply object, or null for a refusal.
  let discover: ((url: string) => Record<string, unknown>) | null = null;
  const use = (url: string, key: string, custom: boolean) => {
    if (url !== wire.serverUrl || key !== wire.serverKey) {
      wire.account = null;
      wire.state = "disconnected";
    }
    Object.assign(wire, { serverUrl: url, serverKey: key, configured: true, isCustomServer: custom });
  };
  const request = (req: Record<string, unknown>) => {
    log.push(req);
    if (req.action === "discoverServer") {
      const answer = discover ? discover(String(req.url)) : { ok: false, error: "no service" };
      return answer.ok === true
        ? { kind: "discovery", url: String(answer.url), key: String(answer.key) }
        : { kind: "error", error: String(answer.error ?? "") };
    }
    wire.error = null;
    if (req.action === "setServer") {
      if (failSet) wire.error = failSet;
      else use(String(req.url), String(req.publicKey), wire.hasDefaultServer);
    }
    if (req.action === "resetServer") use(DEFAULT.url, DEFAULT.key, false);
    if (req.action === "login") wire.account = String(req.email);
    return { kind: "snapshot", snapshot: wire };
  };
  return {
    wire,
    log,
    failSetServer: (message: string) => {
      failSet = message;
    },
    discovers: (answer: ((url: string) => Record<string, unknown>) | null) => {
      discover = answer;
    },
    actions: () => log.filter((r) => r.action !== "status").map((r) => r.action),
    modules: { "dingo-native": { "Dingo.request": request } },
    request,
  };
}

const ZH = { platform: "macos", width: 380, height: 520, locale: "zh-CN" } as const;
const EN = { ...ZH, locale: "en-US" } as const;

describe("checking what the user gives", () => {
  test("a setup link names exactly an address and a key", () => {
    expect(parseLink(link("https://vpn.example.net/", KEY_B))).toEqual({ server: { url: "https://vpn.example.net", key: KEY_B } });
    expect(parseLink(link("https://vpn.example.net/base/", KEY_A))).toEqual({ server: { url: "https://vpn.example.net/base", key: KEY_A } });
    expect(parseLink(`  ${link("http://127.0.0.1:18787", KEY_A)}\n`)).toEqual({ server: { url: "http://127.0.0.1:18787", key: KEY_A } });
    expect(parseLink(`dingo://setup?key=${encodeURIComponent(KEY_A)}&url=${encodeURIComponent("https://a.example")}`)).toEqual({
      server: { url: "https://a.example", key: KEY_A },
    });
  });

  test("a link with the trailing slash Windows' Shell adds is the same link", () => {
    const slashed = `dingo://setup/?url=${encodeURIComponent("https://a.example")}&key=${encodeURIComponent(KEY_A)}`;
    expect(parseLink(slashed)).toEqual({ server: { url: "https://a.example", key: KEY_A } });
    expect(parseLink(slashed.replace("dingo://setup/", "DINGO://SETUP/"))).toEqual({ server: { url: "https://a.example", key: KEY_A } });
    for (const text of [
      `${slashed}&token=secret`,
      `${slashed}&url=https%3A%2F%2Fb.example`,
      `dingo://setup//?url=${encodeURIComponent("https://a.example")}&key=${encodeURIComponent(KEY_A)}`,
      `dingo://setup/x?url=${encodeURIComponent("https://a.example")}&key=${encodeURIComponent(KEY_A)}`,
      `dingo://setup/?url=${encodeURIComponent("https://a.example")}`,
    ]) {
      expect(parseLink(text)).toEqual({ problem: "setup.badLink" });
    }
    expect(parseLink(`dingo://setup/?url=${encodeURIComponent("http://vpn.example.net")}&key=${encodeURIComponent(KEY_A)}`)).toEqual({
      problem: "setup.insecureUrl",
    });
  });

  test("anything else in a link is refused", () => {
    const bad = [
      `${link("https://a.example", KEY_A)}&token=secret`,
      `${link("https://a.example", KEY_A)}&url=https%3A%2F%2Fb.example`,
      `dingo://setup?url=${encodeURIComponent("https://a.example")}`,
      `dingo://login?url=${encodeURIComponent("https://a.example")}&key=${encodeURIComponent(KEY_A)}`,
      `https://a.example/?url=x&key=${encodeURIComponent(KEY_A)}`,
      `dingo://setup?url=%E0%A4%A&key=${encodeURIComponent(KEY_A)}`,
      `dingo://setup?url&key=${encodeURIComponent(KEY_A)}`,
      "",
    ];
    for (const text of bad) expect(parseLink(text)).toEqual({ problem: "setup.badLink" });
    expect(parseLink(link("http://vpn.example.net", KEY_A))).toEqual({ problem: "setup.insecureUrl" });
    expect(parseLink(link("https://a.example", "not-a-key"))).toEqual({ problem: "setup.badKey" });
  });

  test("addresses: HTTPS, or HTTP to this Mac only, with no credentials, query or fragment", () => {
    expect(checkUrl("https://a.example:8443/")).toEqual({ url: "https://a.example:8443" });
    expect(checkUrl("http://localhost:8787")).toEqual({ url: "http://localhost:8787" });
    expect(checkUrl("http://[::1]:8787")).toEqual({ url: "http://[::1]:8787" });
    expect(checkUrl("http://192.168.1.2")).toEqual({ problem: "setup.insecureUrl" });
    for (const bad of ["https://user:pw@a.example", "https://a.example/?x=1", "https://a.example/#x", "ftp://a.example", "a.example", "https://", "https://a .example"]) {
      expect(checkUrl(bad)).toEqual({ problem: "setup.badUrl" });
    }
  });

  test("keys: 32 bytes of standard, padded, canonical base64", () => {
    expect(checkKey(` ${KEY_A} `)).toBe(KEY_A);
    expect(checkKey(KEY_B)).toBe(KEY_B);
    expect(checkKey(KEY_A.slice(0, -1))).toBe(null);
    expect(checkKey(KEY_B.replace(/\+/g, "-").replace(/\//g, "_"))).toBe(null);
    expect(checkKey(`${KEY_A.slice(0, 42)}B=`)).toBe(null);
    expect(checkKey(`${KEY_A}AAAA`)).toBe(null);
  });

  test("the fingerprint is the start of the key's SHA-256, grouped", () => {
    expect(fingerprint(KEY_A)).toBe(FP_A);
    expect(fingerprint(KEY_B)).toBe(FP_B);
    expect(fingerprint("nope")).toBe(null);
  });

  test("the full fingerprint is the whole SHA-256, and the short one is its start", () => {
    expect(fullFingerprint(KEY_B)).toBe(FULL_FP_B);
    expect(fullFingerprint(` ${KEY_B}\n`)).toBe(FULL_FP_B);
    expect(fullFingerprint("nope")).toBe(null);
    expect(FULL_FP_B.startsWith(`${FP_B} `)).toBe(true);
  });
});

describe("with no service set up", () => {
  test("a pasted link is confirmed before anything is saved, and then the login names the service", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor(SEL.link);
    expect(app.texts()).toContain("尚未配置服务");
    expect(app.shows(SEL.email)).toBe(false);
    await app.paste(SEL.link, { text: link("https://vpn.example.net", KEY_B) });
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    expect(app.texts()).toContain("使用此服务？");
    expect(app.texts()).toContain("vpn.example.net");
    expect(app.texts()).toContain(FULL_FP_B);
    expect(native.actions()).toEqual([]);

    await app.press(SEL.cancel);
    await app.waitFor(SEL.link);
    expect(native.actions()).toEqual([]);

    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    await app.press(SEL.confirm);
    await app.waitFor(SEL.email);
    expect(native.log.find((r) => r.action === "setServer")).toEqual({ action: "setServer", url: "https://vpn.example.net", publicKey: KEY_B, source: "link", locale: "zh" });
    expect(app.texts()).toContain("vpn.example.net");
  });

  test("a bad link or address is explained in place and nothing is sent", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor(SEL.link);
    await app.type(SEL.link, "dingo://setup?url=https%3A%2F%2Fa.example");
    await app.press(SEL.next);
    await app.waitFor(SEL.error);
    expect(app.texts()).toContain("这不是有效的 Dingo 设置链接。");

    await app.press(SEL.mode);
    await app.waitFor(SEL.url);
    expect(app.shows(SEL.error)).toBe(false);
    await app.type(SEL.url, "http://vpn.example.net");
    await app.type(SEL.key, KEY_A);
    await app.press(SEL.next);
    await app.waitFor("text:服务地址必须使用 HTTPS（仅本机地址可用 HTTP）。");
    await app.clear(SEL.url);
    await app.type(SEL.url, "https://vpn.example.net");
    await app.waitFor(SEL.error, { state: "gone" });
    await app.type(SEL.key, "abc");
    await app.press(SEL.next);
    await app.waitFor("text:服务公钥无效，应为 44 个字符的 Base64。");
    expect(native.actions()).toEqual([]);

    await app.clear(SEL.key);
    await app.type(SEL.key, KEY_C);
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    expect(native.actions()).toEqual([]);
  });

  test("an address alone reads its key, shows it as unverified, and saves nothing until confirmed", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    native.discovers((url) => ({ ok: true, url, key: KEY_B }));
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor(SEL.link);
    await app.press(SEL.mode);
    await app.type(SEL.url, "https://vpn.example.net/");
    expect(app.shows("id:setup-help")).toBe(false);
    expect(app.accessibility(SEL.key)?.label).toBe("服务公钥（可选）");
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    expect(app.texts()).toContain(FULL_FP_B);
    expect(app.texts()).toContain("读取的公钥未经验证。请向服务方核对指纹。");
    expect(native.actions()).toEqual(["discoverServer"]);
    expect(native.log.find((r) => r.action === "discoverServer")).toEqual({ action: "discoverServer", url: "https://vpn.example.net" });

    await app.press(SEL.cancel);
    await app.waitFor(SEL.url);
    expect(native.actions()).toEqual(["discoverServer"]);
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    await app.press(SEL.confirm);
    await app.waitFor(SEL.email);
    expect(native.log.find((r) => r.action === "setServer")).toEqual({
      action: "setServer",
      url: "https://vpn.example.net",
      publicKey: KEY_B,
      source: "discovered",
      locale: "zh",
    });
    expect(native.log.some((r) => r.action === "login" || "password" in r)).toBe(false);
  });

  test("a key that was typed is pinned as typed and the address is never asked", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    native.discovers((url) => ({ ok: true, url, key: KEY_B }));
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor(SEL.link);
    await app.press(SEL.mode);
    await app.type(SEL.url, "https://vpn.example.net");
    await app.type(SEL.key, KEY_C);
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    expect(app.texts()).not.toContain("读取的公钥未经验证。请向服务方核对指纹。");
    expect(native.actions()).toEqual([]);
  });

  test("a typed key is saved as manual: the request carries no source, exactly as before", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor(SEL.link);
    await app.press(SEL.mode);
    await app.type(SEL.url, "https://vpn.example.net");
    await app.type(SEL.key, KEY_C);
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    await app.press(SEL.confirm);
    await app.waitFor(SEL.email);
    expect(native.log.find((r) => r.action === "setServer")).toEqual({ action: "setServer", url: "https://vpn.example.net", publicKey: KEY_C, locale: "zh" });
  });

  test("a failed lookup, or an answer about another address, is explained and nothing is offered", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor(SEL.link);
    await app.press(SEL.mode);
    await app.type(SEL.url, "https://vpn.example.net");
    await app.press(SEL.next);
    await app.waitFor("text:Couldn't read the key. Check the address or enter the key manually.");
    expect(app.shows(SEL.confirm)).toBe(false);

    native.discovers(() => ({ ok: true, url: "https://elsewhere.example", key: KEY_B }));
    await app.press(SEL.next);
    await app.waitFor("text:Unexpected service response. Enter the key manually.");
    expect(app.shows(SEL.confirm)).toBe(false);

    native.discovers(() => ({ ok: true, url: "https://vpn.example.net", key: "garbage" }));
    await app.press(SEL.next);
    await app.waitFor("text:Unexpected service response. Enter the key manually.");
    expect(native.actions().every((a) => a === "discoverServer")).toBe(true);

    await app.clear(SEL.url);
    await app.type(SEL.url, "http://vpn.example.net");
    await app.press(SEL.next);
    await app.waitFor("text:The service address must use HTTPS (HTTP only for this computer).");
    expect(native.log.filter((r) => r.action === "discoverServer").length).toBe(3);
  });

  test("a link that launched the app opens straight to its confirmation", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    const app = await open("./App.tsx", { ...ZH, modules: native.modules, urlScheme: link("https://vpn.example.net", KEY_B) });
    await app.waitFor(SEL.confirm);
    expect(app.texts()).toContain(FULL_FP_B);
    expect(native.actions()).toEqual([]);
  });

  test("in English", async () => {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false });
    const app = await open("./App.tsx", { ...EN, modules: native.modules });
    await app.waitFor(SEL.link);
    expect(app.texts()).toContain("Service not configured");
    expect(app.shows("id:setup-help")).toBe(false);
    await app.type(SEL.link, "hello");
    await app.press(SEL.next);
    await app.waitFor("text:This isn't a valid Dingo setup link.");
    await app.clear(SEL.link);
    await app.type(SEL.link, link("https://vpn.example.net", KEY_B));
    await app.press(SEL.next);
    await app.waitFor("text:Use this service?");
    expect(app.texts()).toContain("Key fingerprint");
    expect(app.texts()).toContain("Use service");
    expect(app.shows("id:setup-confirm-body")).toBe(false);
    expect(app.texts()).toContain(FULL_FP_B);
  });
});

describe("changing the service", () => {
  async function signedIn(initial: Partial<Wire> = {}, locale: typeof ZH | typeof EN = ZH) {
    const native = fakeNative({ account: "me@example.com", revision: 2, ...initial });
    const app = await open("./App.tsx", { ...locale, modules: native.modules });
    await app.waitFor(SEL.power);
    return { app, native };
  }

  test("a link opened while signed in asks first, warns of signing out, and only then switches", async () => {
    const { app, native } = await signedIn();
    await app.openWithUrl(link("https://other.example.org", KEY_B));
    await app.waitFor(SEL.confirm);
    expect(app.texts()).toContain("切换将断开连接并退出登录。");
    expect(app.texts()).toContain("切换并退出登录");
    expect(app.texts()).toContain("other.example.org");
    expect(native.actions()).toEqual([]);
    expect(native.wire.account).toBe("me@example.com");

    await app.press(SEL.confirm);
    await app.waitFor(SEL.email);
    expect(native.actions()).toEqual(["setServer"]);
    expect(native.log.find((r) => r.action === "setServer")).toMatchObject({ url: "https://other.example.org", publicKey: KEY_B, source: "link" });
    expect(app.texts()).toContain("other.example.org");
  });

  test("a key read from the address never replaces the pinned one by itself", async () => {
    const { app, native } = await signedIn();
    native.discovers((url) => ({ ok: true, url, key: KEY_B }));
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.serviceChange);
    await app.press(SEL.serviceChange);
    await app.waitFor(SEL.link);
    await app.press(SEL.mode);
    await app.type(SEL.url, DEFAULT.url);
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    expect(app.texts()).toContain("该服务的公钥变了");
    expect(native.actions()).toEqual(["discoverServer"]);
    await app.press(SEL.cancel);
    await app.waitFor(SEL.url);
    expect(native.actions()).toEqual(["discoverServer"]);
    expect(native.wire.serverKey).toBe(KEY_A);
    expect(native.wire.account).toBe("me@example.com");

    // Only the user's explicit confirmation takes it, and it is recorded as discovered, not as typed or linked.
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    await app.press(SEL.confirm);
    await app.waitFor(SEL.email);
    expect(native.log.find((r) => r.action === "setServer")).toMatchObject({ url: DEFAULT.url, publicKey: KEY_B, source: "discovered" });
  });

  test("cancelling a link opened while signed in changes nothing", async () => {
    const { app, native } = await signedIn();
    await app.openWithUrl(link("https://other.example.org", KEY_B));
    await app.waitFor(SEL.cancel);
    await app.press(SEL.cancel);
    await app.waitFor(SEL.power);
    expect(native.actions()).toEqual([]);
  });

  test("a new key for the address already in use needs its own explicit confirmation", async () => {
    const { app, native } = await signedIn({}, EN);
    await app.openWithUrl(link(DEFAULT.url, KEY_B));
    await app.waitFor(SEL.confirm);
    expect(app.texts()).toContain("This service's key changed");
    expect(app.texts()).toContain(FULL_FP_B);
    expect(app.texts()).toContain(
      "Someone may be impersonating this service. Verify the key change and fingerprint with your provider first.",
    );
    expect(app.texts()).toContain("Switch and sign out");
    expect(native.actions()).toEqual([]);
    await app.press(SEL.cancel);
    await app.waitFor(SEL.power);
    expect(native.actions()).toEqual([]);
    expect(native.wire.serverKey).toBe(KEY_A);

    await app.openWithUrl(link(DEFAULT.url, KEY_B));
    await app.press(SEL.confirm);
    await app.waitFor(SEL.email);
    expect(native.log.find((r) => r.action === "setServer")).toMatchObject({ url: DEFAULT.url, publicKey: KEY_B });
  });

  for (const platform of ["macos", "windows"] as const)
    test(`${platform}: the smallest window shows the whole fingerprint of a changed key, with both buttons`, async () => {
      for (const locale of ["zh-CN", "en-US"]) {
        const native = fakeNative({ account: "me@example.com", revision: 2 });
        const app = await open("./App.tsx", { platform, width: 360, height: 460, locale, modules: native.modules });
        await app.waitFor(SEL.power);
        await app.openWithUrl(link(DEFAULT.url, KEY_B));
        await app.waitFor(SEL.confirm);
        expect(app.texts()).toContain(FULL_FP_B);
        const shown = app.layout(SEL.confirmFp)!;
        expect(shown.height).toBeGreaterThan(app.layout(SEL.confirmUrl)!.height * 1.5); // it wraps
        for (const id of [SEL.confirmFp, SEL.cancel, SEL.confirm]) {
          const box = app.layout(id)!;
          expect(box.x).toBeGreaterThanOrEqual(0);
          expect(box.y).toBeGreaterThanOrEqual(0);
          expect(box.x + box.width).toBeLessThanOrEqual(360.5);
          expect(box.y + box.height).toBeLessThanOrEqual(460.5);
        }
      }
    });

  test("a new key for the address in use, signed out, is not accepted by a plain 'use'", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor(SEL.loginServer);
    await app.press(SEL.loginServer);
    await app.type(SEL.link, link(DEFAULT.url, KEY_B));
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    expect(app.texts()).toContain("该服务的公钥变了");
    expect(app.texts()).toContain("信任新公钥");
    expect(app.texts()).not.toContain("使用此服务");
  });

  test("a link to the service in use says so and sends nothing", async () => {
    const { app, native } = await signedIn();
    await app.openWithUrl(link(`${DEFAULT.url}/`, DEFAULT.key));
    await app.waitFor("text:已在使用此服务。");
    expect(app.shows(SEL.confirm)).toBe(false);
    expect(native.actions()).toEqual([]);
  });

  test("links of other forms are refused, never applied", async () => {
    const { app, native } = await signedIn();
    await app.openWithUrl(`${link("https://evil.example", KEY_B)}&email=me%40example.com`);
    await app.waitFor("text:这不是有效的 Dingo 设置链接。");
    expect(app.shows(SEL.confirm)).toBe(false);
    expect(native.actions()).toEqual([]);
  });

  test("settings shows the service and its fingerprint, and opens setup to change it", async () => {
    const { app, native } = await signedIn();
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.serviceChange);
    expect(app.texts()).toContain("dingo.example.com");
    expect(app.texts()).toContain(`公钥指纹 ${FP_A}`);
    expect(app.shows(SEL.serviceReset)).toBe(false);
    await app.press(SEL.serviceChange);
    await app.waitFor(SEL.link);
    expect(app.texts()).toContain("更换服务");
    await app.press(SEL.back);
    await app.waitFor(SEL.serviceChange);
    expect(native.actions()).toEqual([]);
  });

  test("the setup page has its own title and back, not the overview / flow switcher or the settings button", async () => {
    const { app, native } = await signedIn();
    expect(app.shows("id:page-tabs")).toBe(true);
    expect(app.shows(SEL.openSettings)).toBe(true);
    expect(app.shows(SEL.back)).toBe(false);

    // From the overview: confirm page, no main navigation, back is the way out.
    await app.openWithUrl(link("https://other.example.org", KEY_B));
    await app.waitFor(SEL.confirm);
    expect(app.shows("id:page-tabs")).toBe(false);
    expect(app.shows(SEL.openSettings)).toBe(false);
    expect(app.shows(SEL.back)).toBe(true);
    expect(app.texts()).toContain("服务");
    expect(app.texts()).toContain("使用此服务？");
    // The confirmation is a modal over the page: the page's own back is behind it, Cancel is the way out (a link
    // opened it, so cancelling leaves the page as back does).
    await app.press(SEL.cancel);
    await app.waitFor(SEL.power);
    expect(app.shows("id:page-tabs")).toBe(true);

    // From settings: cancelling returns to settings, not the overview.
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.serviceChange);
    await app.press(SEL.serviceChange);
    await app.waitFor(SEL.link);
    expect(app.shows("id:page-tabs")).toBe(false);
    expect(app.shows(SEL.openSettings)).toBe(false);
    expect(app.texts()).toContain("更换服务");
    await app.press(SEL.back);
    await app.waitFor(SEL.serviceChange);
    expect(native.actions()).toEqual([]);
  });

  test("a native refusal stays on the confirmation, readable", async () => {
    const { app, native } = await signedIn();
    native.failSetServer("无法保存服务设置。");
    await app.openWithUrl(link("https://other.example.org", KEY_B));
    await app.press(SEL.confirm);
    await app.waitFor("text:无法保存服务设置。");
    expect(app.shows(SEL.confirm)).toBe(true);
    expect(native.wire.account).toBe("me@example.com");
  });

  test("a custom service can go back to the default, after confirming", async () => {
    const { app, native } = await signedIn({ serverUrl: "https://other.example.org", serverKey: KEY_B, isCustomServer: true }, EN);
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.serviceReset);
    expect(app.texts()).toContain("Using a custom service");
    await app.press(SEL.serviceReset);
    await app.waitFor("text:Use the default service?");
    expect(app.texts()).toContain("Switch and sign out");
    expect(native.actions()).toEqual([]);
    await app.press(SEL.confirm);
    await app.waitFor(SEL.email);
    expect(native.actions()).toEqual(["resetServer"]);
    expect(app.texts()).toContain("dingo.example.com");
  });

  test("signed out, the login names the service and can change it before any password is sent", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...ZH, modules: native.modules });
    await app.waitFor(SEL.loginServer);
    expect(app.texts()).toContain("dingo.example.com");
    await app.type(SEL.password, "typed-but-not-sent");
    await app.press(SEL.loginServer);
    await app.waitFor(SEL.link);
    await app.type(SEL.link, link("https://other.example.org", KEY_B));
    await app.press(SEL.next);
    await app.waitFor(SEL.confirm);
    expect(app.shows("id:setup-confirm-body")).toBe(false);
    expect(app.texts()).toContain(FULL_FP_B);
    await app.press(SEL.confirm);
    await app.waitFor(SEL.email);
    expect(native.actions()).toEqual(["setServer"]);
    expect(native.log.some((r) => "password" in r)).toBe(false);
  });
});
