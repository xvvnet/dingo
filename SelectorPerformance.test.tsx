// `nsh test`: small, repeatable performance checks for key user interactions reached through user-semantic
// selectors (`role:`, `label:`, `text:`) rather than test ids. `app.workCounts()` is the deterministic signal:
// it counts the work the app's core did for exactly these steps, so the assertions do not depend on machine
// speed. All data here is synthetic; no real service, key or account is used.

import { describe, expect, open, test } from "nsh/test";
import type { App, WorkCounts } from "nsh/test";

const PASSWORD = "correct-horse";
const EMAIL = "me@example.com";
const NOW = 1_800_000_000_000;

const ROWS = Array.from({ length: 6 }, (_, i) => ({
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
    serverUrl: "https://dingo.example.com",
    serverKey: "",
    hasDefaultServer: true,
    isCustomServer: false,
    flows: ROWS,
    ...initial,
  };
  const request = (req: Record<string, unknown>) => {
    if (req.action === "login") wire.account = String(req.email);
    if (req.action === "connect") {
      wire.state = "connected";
      wire.connectedAt = NOW;
    }
    if (req.action === "disconnect") {
      wire.state = "disconnected";
      wire.connectedAt = null;
    }
    return { kind: "snapshot", snapshot: wire };
  };
  return { wire, modules: { "dingo-native": { "Dingo.request": request } } };
}

const DESKTOP = { platform: "macos", width: 380, height: 520, locale: "en-US", clock: {} } as const;
const MOBILE = {
  platform: "ios",
  width: 390,
  height: 844,
  locale: "en-US",
  safeArea: { top: 47, bottom: 34, left: 0, right: 0 },
  clock: {},
} as const;

function delta(before: WorkCounts, after: WorkCounts): WorkCounts {
  return {
    ops: after.ops - before.ops,
    commits: after.commits - before.commits,
    mountItems: after.mountItems - before.mountItems,
    layouts: after.layouts - before.layouts,
    textMeasures: after.textMeasures - before.textMeasures,
  };
}

// Measured on the integrated UI: since a15cb51 draws the overview's brand mark as an Image rather than a Canvas,
// the two scenarios that mount the overview (desktop.sign-in, desktop.back) mount one fewer item than on 91c1cee
// (315/331 vs 316/332). desktop.sign-in is two lower again (383/313): 315edee adds ref callbacks to the desktop
// login's email and password Inputs for return/submit focus; reverting only those refs restores 385/315, with the
// password ref alone 384/314 and both refs 383/313. Every other work count is unchanged; keep exact equality as the
// regression budget.
const EXPECTED = {
  "desktop.type-email": { ops: 14, commits: 1, mountItems: 1, layouts: 4, textMeasures: 1 },
  "desktop.type-password": { ops: 13, commits: 1, mountItems: 3, layouts: 4, textMeasures: 1 },
  "desktop.sign-in": { ops: 383, commits: 4, mountItems: 313, layouts: 173, textMeasures: 29 },
  "desktop.connect": { ops: 44, commits: 2, mountItems: 52, layouts: 68, textMeasures: 13 },
  "desktop.disconnect": { ops: 29, commits: 2, mountItems: 44, layouts: 50, textMeasures: 0 },
  "desktop.open-flow": { ops: 937, commits: 6, mountItems: 932, layouts: 673, textMeasures: 70 },
  "desktop.flow-search": { ops: 149, commits: 1, mountItems: 95, layouts: 25, textMeasures: 7 },
  "desktop.flow-clear": { ops: 317, commits: 1, mountItems: 255, layouts: 176, textMeasures: 0 },
  "desktop.open-settings": { ops: 323, commits: 2, mountItems: 281, layouts: 121, textMeasures: 28 },
  "desktop.language-zh": { ops: 29, commits: 2, mountItems: 58, layouts: 71, textMeasures: 44 },
  "desktop.back": { ops: 412, commits: 2, mountItems: 331, layouts: 170, textMeasures: 27 },
  "mobile.connect": { ops: 55, commits: 2, mountItems: 92, layouts: 134, textMeasures: 15 },
  "mobile.range-5m": { ops: 12, commits: 1, mountItems: 10, layouts: 17, textMeasures: 4 },
  "mobile.open-language": { ops: 97, commits: 1, mountItems: 78, layouts: 37, textMeasures: 5 },
} as const;

async function measure(app: App, name: keyof typeof EXPECTED, body: () => Promise<void>): Promise<void> {
  const before = app.workCounts();
  await body();
  const d = delta(before, app.workCounts());
  console.log(`selector-perf ${name} ${JSON.stringify(d)}`);
  expect(d).toEqual(EXPECTED[name]);
}

async function desktopSignedIn(initial: Record<string, unknown> = {}): Promise<App> {
  const native = fakeNative({ account: EMAIL, ...initial });
  const app = await open("./App.tsx", { ...DESKTOP, modules: native.modules });
  await app.waitFor("role:switch[Connection]");
  return app;
}

describe("desktop key interactions via user-semantic selectors", () => {
  test("sign in, connect and disconnect", async () => {
    const native = fakeNative();
    const app = await open("./App.tsx", { ...DESKTOP, modules: native.modules });
    await app.waitFor("label:Email");

    await measure(app, "desktop.type-email", () => app.type("label:Email", EMAIL));
    await measure(app, "desktop.type-password", () => app.type("label:Password", PASSWORD));
    await measure(app, "desktop.sign-in", async () => {
      await app.press("role:button[Sign in]");
      await app.waitFor("role:switch[Connection]");
    });
    expect(app.shows("role:switch[Connection]")).toBe(true);

    await measure(app, "desktop.connect", async () => {
      await app.press("role:switch[Connection]");
      await app.waitFor("role:header[Connected]");
    });
    expect(app.accessibility("role:switch[Connection]")?.checked).toBe("true");

    await measure(app, "desktop.disconnect", async () => {
      await app.press("role:switch[Connection]");
      await app.waitFor("role:header[Disconnected]");
    });
    expect(app.accessibility("role:switch[Connection]")?.checked).toBe("false");
  });

  test("open flow, search and clear", async () => {
    const app = await desktopSignedIn();
    await measure(app, "desktop.open-flow", async () => {
      await app.press("role:tab[Flow]");
      await app.waitFor("label:Search");
    });
    expect(app.shows("role:button[Clear]")).toBe(false);

    await measure(app, "desktop.flow-search", async () => {
      await app.type("label:Search", "host-1");
      await app.waitFor("role:button[Clear]");
    });
    expect(app.texts()).toContain("host-1.example.org");

    await measure(app, "desktop.flow-clear", async () => {
      await app.press("role:button[Clear]");
      await app.waitFor("text:host-5.example.org");
    });
    expect(app.shows("role:button[Clear]")).toBe(false);
  });

  test("open settings, switch language and go back", async () => {
    const app = await desktopSignedIn();
    await measure(app, "desktop.open-settings", async () => {
      await app.press("role:button[Settings]");
      await app.waitFor("role:header[Settings]");
    });
    expect(app.shows("role:tab[简体中文]")).toBe(true);

    await measure(app, "desktop.language-zh", async () => {
      await app.press("role:tab[简体中文]");
      await app.waitFor("role:button[返回]");
    });
    expect(app.accessibility("role:tab[简体中文]")?.selected).toBe(true);

    await measure(app, "desktop.back", async () => {
      await app.press("role:button[返回]");
      await app.waitFor("role:switch[连接]");
    });
    expect(app.shows("role:switch[连接]")).toBe(true);
  });
});

describe("mobile key interactions via user-semantic selectors", () => {
  test("connect, change range, open settings language", async () => {
    const native = fakeNative({ account: EMAIL });
    const app = await open("./App.tsx", { ...MOBILE, modules: native.modules });
    await app.waitFor("role:switch[Connection]");

    await measure(app, "mobile.connect", async () => {
      await app.press("role:switch[Connection]");
      await app.waitFor("role:header[Connected]");
    });
    expect(app.accessibility("role:switch[Connection]")?.checked).toBe("true");

    await measure(app, "mobile.range-5m", async () => {
      await app.press("role:tab[5 min]");
    });
    expect(app.accessibility("role:tab[5 min]")?.selected).toBe(true);

    await app.keyboard.press("mod+3");
    await app.waitFor("role:button[Language, System]");
    await measure(app, "mobile.open-language", async () => {
      await app.press("role:button[Language, System]");
      await app.waitFor("role:radio[简体中文]");
    });
    expect(app.shows("role:radio[简体中文]")).toBe(true);
  });
});
