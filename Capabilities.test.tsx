// `nsh test`: the declared least-privilege capabilities, enforced by `nsh test`
// from nsh.json exactly as on a device. Positive paths cover the desktop app's
// three windows, tray/menu/application lifecycle, https openUrl, native update
// and dynamic service modules; negative paths cover undeclared network,
// clipboard, host.call, non-https openUrl and extra/ungranted windows. Every
// network, update and service interaction is a local stub; nothing reaches an
// external service.

import { expect, open, test } from "nsh/test";

const URL = {
  fetch: "https://example.invalid/capabilities",
  https: "https://example.invalid/page",
  http: "http://example.invalid/page",
  mailto: "mailto:help@example.invalid",
  javascript: "javascript:alert(1)",
  file: "file:///tmp/dingo-capabilities",
} as const;

const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const VERSION = { version: "1.0.0", build: 1, nshVersion: "0.10.0", packages: false } as const;

const HARNESS = {
  platform: "macos",
  width: 420,
  height: 320,
  locale: "en-US",
  clipboard: "keep-me",
  network: { [`GET ${URL.fetch}`]: { body: "ok" } },
  host: { params: { qrScanner: true }, handlers: { qrScanner: { ok: true } } },
} as const;

function harnessLog(app: { texts(): string[] }): Record<string, string> {
  const block = app.texts().find((text) => text.includes("ready=1") && text.includes("fetch=")) ?? "";
  const out: Record<string, string> = {};
  for (const line of block.split("\n")) {
    const at = line.indexOf("=");
    if (at > 0) out[line.slice(0, at)] = line.slice(at + 1);
  }
  return out;
}

function parsed(value: string | undefined): Record<string, unknown> {
  return JSON.parse(value ?? "null") as Record<string, unknown>;
}

function has(app: { texts(): string[] }, part: string): boolean {
  return app.texts().some((text) => text.includes(part));
}

async function openHarness() {
  const app = await open("./CapabilitiesHarness.tsx", HARNESS);
  await app.waitUntil(() => has(app, "ready=1"));
  return app;
}

interface Wire {
  configured: boolean;
  account: string | null;
  state: "disconnected" | "connecting" | "connected" | "disconnecting" | "error";
  uploaded: number;
  downloaded: number;
  connectedAt: number | null;
  revision: number;
  reporting: boolean;
  diagnostics: boolean;
  error: string | null;
  serverUrl: string;
  serverKey: string;
  hasDefaultServer: boolean;
  isCustomServer: boolean;
}

/** Native `Dingo.request` stand-in: snapshot, discovery and service switching only. */
function nativeStub(initial: Partial<Wire> = {}) {
  const wire: Wire = {
    configured: true,
    account: "me@example.com",
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 3,
    reporting: false,
    diagnostics: false,
    error: null,
    serverUrl: "",
    serverKey: "",
    hasDefaultServer: false,
    isCustomServer: false,
    ...initial,
  };
  const log: Record<string, unknown>[] = [];
  let discover: ((url: string) => { url: string; key: string } | null) | null = null;
  const request = (req: Record<string, unknown>) => {
    log.push(req);
    if (req.action === "discoverServer") {
      const answer = discover?.(String(req.url)) ?? null;
      return answer
        ? { kind: "discovery", url: answer.url, key: answer.key }
        : { kind: "error", error: "no service" };
    }
    if (req.action === "setServer") {
      wire.serverUrl = String(req.url);
      wire.serverKey = String(req.publicKey);
      wire.configured = true;
      wire.isCustomServer = wire.hasDefaultServer;
      wire.account = null;
      wire.state = "disconnected";
    }
    return { kind: "snapshot", snapshot: wire };
  };
  return {
    wire,
    log,
    discovers: (answer: ((url: string) => { url: string; key: string } | null) | null) => {
      discover = answer;
    },
    actions: () => log.filter((r) => r.action !== "status").map((r) => String(r.action)),
    modules: { "dingo-native": { "Dingo.request": request } },
  };
}

const MAC = { platform: "macos", width: 410, height: 540, locale: "en-US" } as const;
const WINDOWS = { platform: "windows", width: 410, height: 540, locale: "en-US" } as const;

test("declared surfaces work while undeclared network, clipboard, host.call and non-https openUrl are refused", async () => {
  const app = await openHarness();
  const log = harnessLog(app);

  expect(app.requests()).toEqual([]);
  expect(parsed(log.fetch)).toMatchObject({
    code: "ERR_ACCESS_DENIED",
    permission: "network",
    resource: URL.fetch,
    name: "TypeError",
  });

  expect(parsed(log["open-https"])).toEqual({ opened: true });
  for (const url of [URL.http, URL.mailto]) {
    expect(parsed(log[`open:${url}`])).toMatchObject({
      code: "ERR_ACCESS_DENIED",
      permission: "openUrl",
      resource: url,
      name: "Error",
    });
  }
  for (const url of [URL.javascript, URL.file]) {
    expect(parsed(log[`open:${url}`])).toMatchObject({ name: "TypeError" });
  }
  expect(app.openedUrls()).toEqual([URL.https]);

  for (const call of ["readText", "writeText", "hasText"]) {
    expect(parsed(log[`clipboard:${call}`])).toMatchObject({
      code: "ERR_ACCESS_DENIED",
      permission: "clipboard",
      resource: "",
      name: "Error",
    });
  }
  expect(app.clipboard()).toBe("keep-me");

  expect(parsed(log["host-call"])).toMatchObject({
    code: "ERR_ACCESS_DENIED",
    permission: "host",
    resource: "qrScanner",
    name: "Error",
  });
  expect(app.host.calls()).toEqual([]);
  expect(parsed(log["host-params"])).toEqual({ qrScanner: true });

  expect(log["menu-set"]).toBe("ok");
  expect(log["tray-set"]).toBe("ok");
  expect(parsed(log["window-kind"])).toMatchObject({
    code: "ERR_ACCESS_DENIED",
    permission: "windows",
    resource: "bad-kind",
  });
  expect(parsed(log["window-level"])).toMatchObject({
    code: "ERR_ACCESS_DENIED",
    permission: "windows",
    resource: "bad-level",
  });
});

test("application grant allows the application menu shortcut and quitting", async () => {
  const app = await openHarness();
  expect(app.quit()).toBe(false);
  await app.keyboard.press("mod+9");
  await app.waitUntil(() => has(app, "menu=selected"));
  expect(harnessLog(app).menu).toBe("selected");
  await app.press("id:quit-app");
  await app.waitUntil(() => app.quit());
  expect(app.quit()).toBe(true);
});

test("windows grant allows three windows and refuses a fourth", async () => {
  const app = await openHarness();
  await app.press("id:open-popup-1");
  await app.waitUntil(() => has(app, "window-popup-1=opened"));
  await app.press("id:open-popup-2");
  await app.waitUntil(() => has(app, "window-popup-2=opened"));
  expect(app.windowIds()).toEqual(["main", "popup-1", "popup-2"]);

  await app.press("id:open-popup-3");
  await app.waitUntil(() => has(app, "window-popup-3="));
  expect(parsed(harnessLog(app)["window-popup-3"])).toMatchObject({
    code: "ERR_ACCESS_DENIED",
    permission: "windows",
    resource: "popup-3",
  });
  expect(app.windowIds()).toEqual(["main", "popup-1", "popup-2"]);
});

test("the desktop app opens its main, desktop-month and tray-panel windows under the grant", async () => {
  const native = nativeStub();
  const app = await open("./App.tsx", {
    ...MAC,
    storage: { desktopCalendar: "1" },
    modules: native.modules,
  });
  await app.waitFor("id:desktop-calendar");
  expect(app.windowIds()).toContain("main");
  expect(app.windowIds()).toContain("desktop-calendar");

  // The application menu is real and its shortcut reaches Settings.
  await app.keyboard.press("mod+,");
  await app.waitFor("id:update-action");

  // Clicking the desktop month opens the tray panel: all three windows are open.
  await app.press("id:desktop-calendar");
  await app.waitFor("id:tray-panel");
  expect(app.windowIds()).toContain("main");
  expect(app.windowIds()).toContain("desktop-calendar");
  expect(app.windowIds()).toContain("tray-panel");
  expect(app.windowIds()).toHaveLength(3);
});

test("updates use the dynamic server feed and native updater, opening only https pages", async () => {
  const native = nativeStub({
    serverUrl: "https://dynamic.example.test/base",
    serverKey: KEY,
    hasDefaultServer: true,
    isCustomServer: true,
  });
  const asked: Record<string, unknown>[] = [];
  const app = await open("./App.tsx", {
    ...MAC,
    modules: {
      ...native.modules,
      "nsh/updater": {
        shellInfo: VERSION,
        checkForUpdate: (options: Record<string, unknown>) => {
          asked.push(options);
          return {
            version: "1.1.0",
            notes: "Fixes",
            url: "https://example.invalid/Dingo-1.1.0.dmg",
            canInstall: false,
            shell: false,
          };
        },
        downloadUpdate: () => {},
        installAndRestart: () => {},
      } as never,
    },
  });
  await app.waitFor("id:open-settings");
  await app.press("id:open-settings");
  await app.waitFor("id:update-action");
  await app.press("id:update-action");
  await app.waitUntil(() => has(app, "1.1.0"));
  await app.press("id:update-action");
  await app.waitUntil(() => app.openedUrls().length === 1);

  expect(asked).toEqual([{ locale: "en", url: "https://dynamic.example.test/base/v1/updates/latest.json" }]);
  expect(app.openedUrls()).toEqual(["https://example.invalid/Dingo-1.1.0.dmg"]);
  // The updater and dynamic server feed are native NSH/Dingo modules, not JS fetch.
  expect(app.requests()).toEqual([]);
});

test("Windows native update download stays on the native module without JS network", async () => {
  const native = nativeStub();
  const calls: string[] = [];
  const app = await open("./App.tsx", {
    ...WINDOWS,
    modules: {
      ...native.modules,
      "dingo-native": {
        ...native.modules["dingo-native"],
        "Dingo.windowsUpdate": (action: string) => {
          calls.push(action);
          return { ok: true };
        },
      },
      "nsh/updater": {
        shellInfo: VERSION,
        checkForUpdate: () => ({
          version: "1.1.0",
          notes: "Fixes",
          url: "https://example.invalid/Dingo-windows-x86_64.zip",
          canInstall: false,
          shell: false,
        }),
        downloadUpdate: () => {},
        installAndRestart: () => {},
      } as never,
    },
  });
  await app.waitFor("id:open-settings");
  await app.press("id:open-settings");
  await app.waitFor("id:update-action");
  await app.press("id:update-action");
  await app.waitUntil(() => has(app, "1.1.0"));
  await app.press("id:update-action");
  await app.waitUntil(() => calls.includes("download"));

  expect(calls).toEqual(["download"]);
  expect(app.openedUrls()).toEqual([]);
  expect(app.requests()).toEqual([]);
});

test("dynamic service discovery and switching use the native module without a static host whitelist", async () => {
  const dynamic = "https://dynamic.example.test/base";
  const native = nativeStub({ configured: false, account: null, serverUrl: "", serverKey: "" });
  native.discovers((url) => ({ url, key: KEY }));
  const app = await open("./App.tsx", {
    ...MAC,
    width: 380,
    height: 520,
    modules: native.modules,
  });
  await app.waitFor("id:setup-link");
  await app.press("id:setup-mode");
  await app.type("id:setup-url", dynamic);
  await app.press("id:setup-continue");
  await app.waitFor("id:setup-confirm");
  expect(native.actions()).toEqual(["discoverServer"]);
  expect(native.log.find((r) => r.action === "discoverServer")).toMatchObject({ url: dynamic });

  await app.press("id:setup-confirm");
  await app.waitFor("id:login-email");
  expect(native.actions()).toEqual(["discoverServer", "setServer"]);
  expect(native.log.find((r) => r.action === "setServer")).toMatchObject({
    url: dynamic,
    publicKey: KEY,
    source: "discovered",
    locale: "en",
  });
  expect(app.requests()).toEqual([]);
  expect(app.openedUrls()).toEqual([]);
});
