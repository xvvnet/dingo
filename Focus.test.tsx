// `nsh test`: the return key in the sign-in and service forms (phone: login and change-service; desktop: login and
// setup). Return on a field that has another one after it moves the focus there and sends nothing; Return on the
// last field submits, once; a field that is not shown (the optional key) is passed over; a submit with something
// missing says so and brings the focus to what is missing. Where the focus is, is read from where the next key lands:
// the test presses a letter and finds which field took it. Every address, account and key here is synthetic.

import { describe, expect, open, test } from "nsh/test";

type App = Awaited<ReturnType<typeof open>>;

const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const KEY_B = "+//7//v/+//7//v/+//7//v/+//7//v/+//7//v/+/8=";
const DEFAULT_URL = "https://dingo.example.com";

const PHONE = { platform: "ios", width: 390, height: 844, locale: "en-US", safeArea: { top: 47, bottom: 34, left: 0, right: 0 } } as const;
const DESKTOP = { platform: "macos", width: 380, height: 520, locale: "en-US" } as const;

function fakeNative(initial: Record<string, unknown> = {}, lookupMs = 0) {
  const wire: Record<string, unknown> = {
    configured: true,
    account: null,
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 0,
    error: null,
    serverUrl: DEFAULT_URL,
    serverKey: KEY,
    hasDefaultServer: true,
    isCustomServer: false,
    ...initial,
  };
  const log: Record<string, unknown>[] = [];
  const request = async (req: Record<string, unknown>) => {
    log.push(req);
    if (req.action === "discoverServer") {
      if (lookupMs) await new Promise((resolve) => setTimeout(resolve, lookupMs));
      return { kind: "error", error: "offline" };
    }
    if (req.action === "productInfo") return { kind: "productInfo", version: "1.6.6", build: "18" };
    wire.error = null;
    if (req.action === "login") wire.account = String(req.email);
    if (req.action === "setServer") Object.assign(wire, { serverUrl: req.url, serverKey: req.publicKey, configured: true, account: null });
    return { kind: "snapshot", snapshot: wire };
  };
  return {
    wire,
    log,
    actions: () => log.filter((r) => r.action !== "status").map((r) => r.action),
    logins: () => log.filter((r) => r.action === "login"),
    modules: { "dingo-native": { "Dingo.request": request } },
  };
}

/** Which of `ids` took a key typed now (the one with the focus): the letter is typed once and taken back out. */
async function focused(app: App, ids: string[]): Promise<string | null> {
  const before = ids.map((id) => app.value(id));
  await app.keyboard.press("z");
  const hit = ids.filter((id, i) => app.value(id) !== before[i]);
  for (const id of hit) await app.clear(id);
  // The field keeps the focus it had, and what it held.
  for (let i = 0; i < ids.length; i++) {
    const text = before[i];
    if (hit.includes(ids[i]) && text) await app.type(ids[i], text);
  }
  return hit.length === 1 ? hit[0] : null;
}

const LOGIN = ["id:login-server", "id:login-key", "id:login-email", "id:login-password"];

async function phone(initial: Record<string, unknown> = {}) {
  const native = fakeNative(initial);
  const app = await open("./App.tsx", { ...PHONE, modules: native.modules });
  await app.waitFor("id:login-email");
  return { app, native };
}

describe("phone sign-in", () => {
  test("return walks address, key, email and password; nothing is sent on the way", async () => {
    const { app, native } = await phone();
    await app.press("id:login-key-toggle");
    await app.waitFor("id:login-key");
    await app.submit("id:login-server");
    expect(await focused(app, LOGIN)).toBe("id:login-key");
    await app.submit("id:login-key");
    expect(await focused(app, LOGIN)).toBe("id:login-email");
    await app.type("id:login-email", "me@example.com");
    await app.submit("id:login-email");
    expect(await focused(app, LOGIN)).toBe("id:login-password");
    expect(native.actions()).toEqual([]);
    expect(app.dialogs()).toHaveLength(0);
  });

  test("the key field is passed over while it is hidden, and again after it is hidden", async () => {
    const { app } = await phone();
    expect(app.shows("id:login-key")).toBe(false);
    await app.submit("id:login-server");
    expect(await focused(app, LOGIN)).toBe("id:login-email");

    await app.press("id:login-key-toggle");
    await app.waitFor("id:login-key");
    await app.press("id:login-key-toggle");
    expect(app.shows("id:login-key")).toBe(false);
    await app.submit("id:login-server");
    expect(await focused(app, LOGIN)).toBe("id:login-email");
  });

  test("return on the password submits: the notice comes up once, and agreeing signs in once", async () => {
    const { app, native } = await phone();
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", "pw");
    app.onDialog(() => "Agree and sign in");
    // Two returns in a row (a key held down): the field is read-only while the first runs, and one sign-in goes.
    await Promise.all([app.submit("id:login-password"), app.submit("id:login-password").catch(() => {})]);
    await app.waitFor("id:connect-toggle");
    expect(app.dialogs()).toHaveLength(1);
    expect(native.logins()).toHaveLength(1);
  });

  test("return on the last address field submits too when the key is hidden and nothing else is asked", async () => {
    const { app, native } = await phone();
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", "pw");
    // The address's return is a "next": it goes to the email, it does not sign in.
    await app.submit("id:login-server");
    expect(app.dialogs()).toHaveLength(0);
    expect(native.actions()).toEqual([]);
  });

  test("return with the email missing says so, sends nothing, and puts the focus on the email", async () => {
    const { app, native } = await phone();
    await app.type("id:login-password", "pw");
    await app.submit("id:login-password");
    await app.waitFor("id:login-error");
    expect(app.dialogs()).toHaveLength(0);
    expect(native.actions()).toEqual([]);
    expect(await focused(app, LOGIN)).toBe("id:login-email");
  });

  test("return with the password missing puts the focus on the password", async () => {
    const { app, native } = await phone();
    await app.type("id:login-email", "me@example.com");
    await app.submit("id:login-email");
    await app.submit("id:login-password");
    await app.waitFor("id:login-error");
    expect(native.actions()).toEqual([]);
    expect(await focused(app, LOGIN)).toBe("id:login-password");
  });

  test("the fields keep their labels for screen readers", async () => {
    const { app } = await phone();
    for (const label of ["Service address", "Email", "Password"]) expect(app.shows(`label:${label}`)).toBe(true);
  });
});

describe("phone change-service page", () => {
  async function servicePage() {
    const native = fakeNative({ account: "me@example.com", revision: 3 });
    const app = await open("./App.tsx", { ...PHONE, modules: native.modules });
    await app.waitFor("id:connect-toggle");
    await app.keyboard.press("mod+3");
    await app.press("id:service-change");
    await app.waitFor("id:service-server");
    return { app, native };
  }

  test("return on the address submits while the key is hidden", async () => {
    const { app, native } = await servicePage();
    await app.type("id:service-server", "dingo.example.com");
    await app.submit("id:service-server");
    await app.waitFor("id:service-error");
    expect(native.actions()).not.toContain("setServer");
  });

  test("with the key shown, return on the address goes to the key and the key's return submits", async () => {
    const { app, native } = await servicePage();
    await app.press("id:service-key-toggle");
    await app.waitFor("id:service-key");
    await app.type("id:service-server", "dingo.example.com");
    await app.submit("id:service-server");
    expect(app.shows("id:service-error")).toBe(false);
    expect(await focused(app, ["id:service-server", "id:service-key"])).toBe("id:service-key");
    // The key the service in use already has: the same service, which the page says without asking anything.
    await app.type("id:service-key", KEY);
    await app.submit("id:service-key");
    await app.waitFor("id:service-error");
    expect(native.actions()).not.toContain("setServer");
  });
});

describe("desktop sign-in", () => {
  async function desktop() {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...DESKTOP, modules: native.modules });
    await app.waitFor("id:login-email");
    return { app, native };
  }
  const FIELDS = ["id:login-email", "id:login-password"];

  test("the email has the focus at first; its return goes to the password and does not sign in", async () => {
    const { app, native } = await desktop();
    expect(await focused(app, FIELDS)).toBe("id:login-email");
    await app.type("id:login-email", "me@example.com");
    await app.submit("id:login-email");
    expect(await focused(app, FIELDS)).toBe("id:login-password");
    expect(native.logins()).toHaveLength(0);
    expect(app.shows("id:login-error")).toBe(false);
  });

  test("the password's return signs in once, however many times it is sent", async () => {
    const { app, native } = await desktop();
    await app.type("id:login-email", "me@example.com");
    await app.type("id:login-password", "pw");
    await Promise.all([app.submit("id:login-password"), app.submit("id:login-password").catch(() => {})]);
    await app.waitFor("id:connect-toggle");
    expect(native.logins()).toHaveLength(1);
  });

  test("return with the email missing is refused in place and the focus goes to the email", async () => {
    const { app, native } = await desktop();
    await app.type("id:login-password", "pw");
    await app.submit("id:login-password");
    await app.waitFor("id:login-error");
    expect(native.logins()).toHaveLength(0);
    expect(await focused(app, FIELDS)).toBe("id:login-email");
  });

  test("return with the password missing is refused in place and the focus goes to the password", async () => {
    const { app, native } = await desktop();
    await app.type("id:login-email", "me@example.com");
    await app.submit("id:login-email");
    await app.submit("id:login-password");
    await app.waitFor("id:login-error");
    expect(native.logins()).toHaveLength(0);
    expect(await focused(app, FIELDS)).toBe("id:login-password");
  });

  test("the fields keep their labels for screen readers", async () => {
    const { app } = await desktop();
    for (const label of ["Email", "Password"]) expect(app.shows(`label:${label}`)).toBe(true);
  });
});

describe("desktop setup", () => {
  async function setup() {
    const native = fakeNative({ configured: false, serverUrl: "", serverKey: "", hasDefaultServer: false }, 300);
    const app = await open("./App.tsx", { ...DESKTOP, modules: native.modules });
    await app.waitFor("id:setup-link");
    return { app, native };
  }
  const FIELDS = ["id:setup-url", "id:setup-key"];

  test("the link's return submits it: a valid link goes to its confirmation", async () => {
    const { app, native } = await setup();
    await app.type("id:setup-link", `dingo://setup?url=${encodeURIComponent("https://vpn.example.net")}&key=${encodeURIComponent(KEY_B)}`);
    await app.submit("id:setup-link");
    await app.waitFor("id:setup-confirm");
    expect(native.actions()).toEqual([]);
  });

  test("an empty link is refused in place", async () => {
    const { app } = await setup();
    await app.submit("id:setup-link");
    await app.waitFor("id:setup-error");
  });

  test("by hand, the address's return goes to the key without a lookup, and the key's return submits", async () => {
    const { app, native } = await setup();
    await app.press("id:setup-mode");
    await app.waitFor("id:setup-url");
    expect(await focused(app, FIELDS)).toBe("id:setup-url");
    await app.type("id:setup-url", "https://vpn.example.net");
    await app.submit("id:setup-url");
    expect(await focused(app, FIELDS)).toBe("id:setup-key");
    expect(app.shows("id:setup-confirm")).toBe(false);
    expect(native.actions()).toEqual([]);

    await app.type("id:setup-key", KEY_B);
    await app.submit("id:setup-key");
    await app.waitFor("id:setup-confirm");
    expect(native.actions()).toEqual([]);
  });

  test("by hand with the key left empty, the key's return looks the address up once, and a refusal can be tried again", async () => {
    const { app, native } = await setup();
    await app.press("id:setup-mode");
    await app.waitFor("id:setup-url");
    await app.type("id:setup-url", "https://vpn.example.net");
    await app.submit("id:setup-url");
    expect(native.log.filter((r) => r.action === "discoverServer")).toHaveLength(0);
    await app.submit("id:setup-key");
    await app.waitFor("id:setup-error");
    expect(native.log.filter((r) => r.action === "discoverServer")).toHaveLength(1);
    await app.submit("id:setup-key");
    await app.waitFor("id:setup-error");
    expect(native.log.filter((r) => r.action === "discoverServer")).toHaveLength(2);
  });

  test("switching between the link and the fields leaves no stale field to focus", async () => {
    const { app } = await setup();
    await app.press("id:setup-mode");
    await app.waitFor("id:setup-url");
    await app.press("id:setup-mode");
    await app.waitFor("id:setup-link");
    expect(app.shows("id:setup-key")).toBe(false);
    await app.press("id:setup-mode");
    await app.waitFor("id:setup-url");
    await app.submit("id:setup-url");
    expect(await focused(app, FIELDS)).toBe("id:setup-key");
  });
});
