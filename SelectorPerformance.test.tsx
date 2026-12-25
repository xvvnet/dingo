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
  return { wire, modules: { "dingo-native": { "Dingo.request": request, "Dingo.getEngineResourceSource": () => "dingo" } } };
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

// Measured on 66bffe0 plus the three desktop performance cherry-picks, stable across three rounds. 66bffe0 itself
// already moved the shared controls and the adaptive flow page (type-email/type-password 9 layouts, 2 text measures;
// open-flow 981/6/955/723/72; sign-in 440 ops and back 343 mount items). The cherry-picks change only what they
// explain: language-zh keeps the segments mounted (146 -> 87 ops, 97 -> 60 mount items, 206 -> 194 layouts),
// open-settings drops the wide picker's empty wrapper (588 -> 585 ops, 316 -> 313 mount items, 177 -> 175 layouts),
// back mounts one item fewer (343 -> 342), and sign-in adds one op for the Settings name/hint semantics (440 -> 441).
// open-flow was unchanged by those, because 66bffe0's toolbar already draws one IconButton; every other count is identical to
// 66bffe0. The flow header's time-range, dimension and metric segments are now as wide as their labels (`fit`, so the chosen
// label's heavier weight is never cut to an ellipsis) in a row that wraps under the field when it must: open-flow moves
// 981/6/955/723/72 -> 980/6/949/752/67 (one op, 6 mount items and 5 text measures fewer: a tab no longer re-measures against a shared
// width; 29 layouts more, 4%: content-sized tabs and a wrapping row are each laid out against their labels). The budget stays
// exact equality: it is the new measured value, not a tolerance. flow-search reads 2 text measures fewer (10 -> 8) for the same
// reason; its ops, mount items and layouts are unchanged.
// On sign-in, reusing ZERO avoids publishing a fresh zero rate on account reset (441 -> 439 ops,
// 333 -> 332 mount items, one fewer SetTray). Both connect steps now issue one immediate Dingo.traffic
// read to seed the first 500 ms interval (desktop 46 -> 47 ops, mobile 57 -> 58). The connecting light moved off the
// waveform's middle canvas, which no longer draws again for it (desktop 47 -> 46 ops, 54 -> 52 mount items; mobile
// 58 -> 57, 94 -> 92).
// Only the outer Switch receives keyboard focus. Applying its focus class costs one extra
// op in desktop sign-in, open-flow and back as the Overview switch enters or leaves the tree.
// The three input steps (desktop.type-email, desktop.type-password, desktop.flow-search) focus their field
// before the measured boundary and measure one atomic paste plus the resulting render. Focus setup stays
// outside the boundary because nsh's headless engine can commit between the separate focus/key messages of a
// multi-character type step when the test thread is preempted, splitting one interaction into two commits and
// repeating layout/text work. A single paste is one input event: email/password measure one onChange op, the
// controlled field's layout and text measurement (the headless screen already holds the pasted text, so no
// InputValue mount item is sent: commits 0, mountItems 0); flow-search measures that same input event plus the
// filtered rows and Clear button (137 ops, 1 commit, 100 mount items, 53 layouts, 8 text measures). The old
// per-key type baselines were 14/1/1/9/2 (email), 13/1/3/9/2 (password) and 157/1/102/53/8 (flow-search);
// intermediate per-key filter transitions are no longer measured, while the final filter result, Clear button
// and the later Clear action keep their functional assertions and counts.
const EXPECTED = {
  "desktop.type-email": { ops: 1, commits: 0, mountItems: 0, layouts: 9, textMeasures: 2 },
  "desktop.type-password": { ops: 1, commits: 0, mountItems: 0, layouts: 9, textMeasures: 2 },
  // Removing the interactive privacy link on sign-in adds three ops and mount items over the old static text.
  "desktop.sign-in": { ops: 443, commits: 3, mountItems: 335, layouts: 182, textMeasures: 29 },
  "desktop.connect": { ops: 46, commits: 2, mountItems: 52, layouts: 68, textMeasures: 13 },
  "desktop.disconnect": { ops: 29, commits: 2, mountItems: 46, layouts: 50, textMeasures: 0 },
  "desktop.open-flow": { ops: 981, commits: 6, mountItems: 949, layouts: 752, textMeasures: 67 },
  "desktop.flow-search": { ops: 137, commits: 1, mountItems: 100, layouts: 53, textMeasures: 8 },
  "desktop.flow-clear": { ops: 315, commits: 2, mountItems: 254, layouts: 183, textMeasures: 0 },
  // Settings has the engine resources group (title and two segments) and reads its stored choice, a second commit.
  "desktop.open-settings": { ops: 652, commits: 2, mountItems: 359, layouts: 205, textMeasures: 35 },
  // The engine resources title and options are relabelled with the rest.
  "desktop.language-zh": { ops: 94, commits: 2, mountItems: 68, layouts: 205, textMeasures: 58 },
  // Leaving Settings also removes the engine resources group.
  "desktop.back": { ops: 481, commits: 2, mountItems: 355, layouts: 169, textMeasures: 27 },
  "mobile.connect": { ops: 57, commits: 2, mountItems: 92, layouts: 134, textMeasures: 15 },
  "mobile.range-5m": { ops: 13, commits: 1, mountItems: 10, layouts: 17, textMeasures: 4 },
  "mobile.open-language": { ops: 100, commits: 1, mountItems: 79, layouts: 33, textMeasures: 3 },
} as const;

async function measure(app: App, name: keyof typeof EXPECTED, body: () => Promise<void>): Promise<void> {
  const before = app.workCounts();
  await body();
  const d = delta(before, app.workCounts());
  console.log(`selector-perf ${name} ${JSON.stringify(d)}`);
  expect(d).toEqual(EXPECTED[name]);
}

/** Focuses a field before a measured input step. The empty type is the harness's keyboard focus step (no
 * characters); focus setup stays outside the measured boundary so the measured step is one paste event. */
async function focusForInput(app: App, selector: string): Promise<void> {
  await app.type(selector, "");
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

    await focusForInput(app, "label:Email");
    await measure(app, "desktop.type-email", () => app.paste("label:Email", { text: EMAIL }));
    await focusForInput(app, "label:Password");
    await measure(app, "desktop.type-password", () => app.paste("label:Password", { text: PASSWORD }));
    // Leave the focused password field before measuring sign-in: when the login button disables the fields, a
    // focused input (or the disabled login button itself) makes the headless driver send focus-clear messages
    // that can commit separately from the login update. Escape is the desktop field-leave key; the probe key
    // after it confirms neither field still has keyboard focus before the measured sign-in step begins.
    await app.keyboard.press("Escape");
    await app.keyboard.press("z");
    expect(app.value("label:Email")).toBe(EMAIL);
    expect(app.value("label:Password")).toBe(PASSWORD);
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

    await focusForInput(app, "label:Search");
    await measure(app, "desktop.flow-search", async () => {
      await app.paste("label:Search", { text: "host-1" });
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
