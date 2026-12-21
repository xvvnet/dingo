// `nsh test`: the Android phone and tablet client (src/mobile/**), opened headless as Android. The same pages as the
// iPhone's, with what is Android's: the system back button, the scanner's own permission wording, and in-app updates
// in Settings (typed `Dingo.androidUpdate`: a found update waits for a yes before it is downloaded, a downloaded one
// for another before the installer takes over). A fake native module answers `Dingo.request` and `Dingo.androidUpdate`;
// every address, account and version here is synthetic.

import { describe, expect, open, test } from "nsh/test";

const KEY_A = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const PHONE = { platform: "android", width: 412, height: 915, locale: "en-US", safeArea: { top: 32, bottom: 24, left: 0, right: 0 } } as const;
const PHONE_ZH = { ...PHONE, locale: "zh-CN" } as const;
const TABLET = { ...PHONE, width: 800, height: 1280 } as const;
const SCANNER = { params: { qrScanner: true } };
const link = (url: string, key: string) => `dingo://setup?url=${encodeURIComponent(url)}&key=${encodeURIComponent(key)}`;

type Reply = { state: string; version?: string | null; received?: number | null; total?: number | null; error?: string | null; notes?: string | null };

/** A fake native: a signed-in session and a scripted update. `update.now` is what native reports next; steps move it. */
function fakeNative(initial: Record<string, unknown> = {}) {
  const wire: Record<string, unknown> = {
    configured: true,
    account: "me@example.com",
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 3,
    error: null,
    serverUrl: "https://dingo.example.com",
    serverKey: KEY_A,
    hasDefaultServer: true,
    isCustomServer: false,
    ...initial,
  };
  const steps: string[] = [];
  const update: { now: Reply; failNext: string | null; onStep: (step: string) => Reply | void } = {
    now: { state: "idle" },
    failNext: null,
    onStep: () => {},
  };
  const request = (req: Record<string, unknown>) => {
    if (req.action === "productInfo") return { kind: "productInfo", version: "1.6.5", build: "17" };
    if (req.action === "discoverServer") return { kind: "error", error: "offline" };
    return { kind: "snapshot", snapshot: wire };
  };
  const androidUpdate = (step: string) => {
    if (step !== "status") steps.push(step);
    if (update.failNext === step) {
      update.failNext = null;
      throw new Error("network is unreachable");
    }
    const next = update.onStep(step);
    if (next) update.now = next;
    return update.now;
  };
  return { wire, update, steps, modules: { "dingo-native": { "Dingo.request": request, "Dingo.androidUpdate": androidUpdate } } };
}

async function signedIn(options: Record<string, unknown> = PHONE, initial: Record<string, unknown> = {}) {
  const native = fakeNative(initial);
  const app = await open("./App.tsx", { ...options, modules: native.modules });
  await app.waitFor("id:connect-toggle");
  return { app, native };
}

async function toSettings(app: Awaited<ReturnType<typeof open>>) {
  await app.keyboard.press("mod+3");
  await app.waitFor("id:mobile-settings");
}

describe("back button", () => {
  test("a tab's first page goes back to the overview, and a pushed page is popped first", async () => {
    const { app } = await signedIn();
    await toSettings(app);
    await app.press("id:service-change");
    await app.waitFor("id:mobile-service");
    // The stack takes the press: the pushed page goes, the tab stays.
    await app.back();
    await app.waitFor("id:mobile-settings");
    expect(app.shows("id:mobile-service")).toBe(false);
    // The first page of another tab goes to the first tab.
    await app.back();
    await app.waitFor("id:connect-toggle");
    expect(app.shows("id:mobile-settings")).toBe(false);
  });

  test("the scanner takes the press first and leaves the page as it was", async () => {
    const { app } = await signedIn({ ...PHONE, host: SCANNER });
    await toSettings(app);
    await app.press("id:service-change");
    await app.waitFor("id:service-scan");
    await app.press("id:service-scan");
    await app.waitFor("id:service-qr-scanner");
    await app.back();
    expect(app.shows("id:service-qr-scanner")).toBe(false);
    expect(app.shows("id:mobile-service")).toBe(true);
  });
});

describe("scanner", () => {
  test("a host that switched the scanner on mounts it on Android, and what it reads fills the fields", async () => {
    const native = fakeNative({ account: null });
    const app = await open("./App.tsx", { ...PHONE, host: SCANNER, modules: native.modules });
    await app.waitFor("id:login-scan");
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    expect(app.nativeProps("id:login-qr-scanner")?.name).toBe("dingo.qr-scanner");
    await app.nativeEvent("id:login-qr-scanner", "scan", { link: link("https://vpn.example.net", KEY_A) });
    await app.waitFor("id:login-key");
    expect(app.value("id:login-server")).toBe("vpn.example.net");
    expect(app.value("id:login-key")).toBe(KEY_A);
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
  });

  test("a denied camera is told in Android's words, in both languages", async () => {
    for (const [options, expected] of [
      [PHONE, "Allow camera access for Dingo in system settings or paste the setup link."],
      [PHONE_ZH, "请在系统设置中允许 Dingo 使用相机，或粘贴设置链接。"],
    ] as const) {
      const native = fakeNative({ account: null });
      const app = await open("./App.tsx", { ...options, host: SCANNER, modules: native.modules });
      await app.waitFor("id:login-scan");
      await app.press("id:login-scan");
      await app.waitFor("id:login-qr-scanner");
      await app.nativeEvent("id:login-qr-scanner", "error", { reason: "permission" });
      await app.waitFor("id:login-error");
      expect(app.texts()).toContain(expected);
      expect(app.texts().join(" ")).not.toContain("iOS");
    }
  });

  test("without the capability the button says so and no camera is mounted", async () => {
    const native = fakeNative({ account: null });
    const app = await open("./App.tsx", { ...PHONE, modules: native.modules });
    await app.waitFor("id:login-scan");
    await app.press("id:login-scan");
    await app.waitFor("id:login-error");
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
  });
});

describe("updates", () => {
  test("the section is Android's: an iPhone's Settings has none, and a host can switch it off", async () => {
    const ios = await signedIn({ ...PHONE, platform: "ios" });
    await toSettings(ios.app);
    expect(ios.app.shows("id:settings-update")).toBe(false);

    const off = await signedIn({ ...PHONE, host: { params: { androidUpdate: false } } });
    await toSettings(off.app);
    expect(off.app.shows("id:settings-update")).toBe(false);

    const on = await signedIn();
    await toSettings(on.app);
    expect(on.app.shows("id:settings-update")).toBe(true);
    expect(on.app.shows("id:update-check")).toBe(true);
  });

  test("a found update waits for a yes, then downloads, then waits for another before installing", async () => {
    const { app, native } = await signedIn();
    native.update.onStep = (step) => {
      if (step === "check") return { state: "available", version: "1.7.0", notes: "Faster reconnects" };
      if (step === "download") return { state: "downloading", version: "1.7.0", received: 256, total: 1024 };
      if (step === "install") return { state: "installing", version: "1.7.0" };
    };
    await toSettings(app);
    await app.press("id:update-check");
    await app.waitFor("id:update-download");
    expect(app.texts()).toContain("1.6.5 (17)");
    expect(app.texts()).toContain("Version 1.7.0 available");

    // No: nothing is downloaded.
    app.onDialog(() => "Cancel");
    await app.press("id:update-download");
    expect(app.dialogs()).toHaveLength(1);
    expect(app.dialogs()[0].title).toBe("Download the update?");
    expect(app.dialogs()[0].message).toContain("Faster reconnects");
    expect(native.steps).toEqual(["check"]);

    // Yes: it downloads, and the progress follows native until it is ready.
    app.onDialog(() => "Download");
    await app.press("id:update-download");
    await app.waitFor("id:update-progress");
    expect(app.texts()).toContain("25%");
    expect(native.steps).toEqual(["check", "download"]);
    native.update.now = { state: "downloading", version: "1.7.0", received: 1024, total: 1024 };
    native.update.onStep = (step) => (step === "install" ? { state: "installing", version: "1.7.0" } : undefined);
    await app.wait(1300);
    native.update.now = { state: "ready", version: "1.7.0" };
    await app.waitFor("id:update-install");
    expect(app.shows("id:update-progress")).toBe(false);

    // The install asks once more (it restarts the app and interrupts the VPN); the system's installer asks after.
    app.onDialog(() => "Cancel");
    await app.press("id:update-install");
    expect(native.steps).toEqual(["check", "download"]);
    app.onDialog(() => "Install update");
    await app.press("id:update-install");
    await app.waitUntil(() => native.steps.includes("install"));
    expect(app.texts()).toContain("Installing 1.7.0…");
  });

  test("a download can be cancelled", async () => {
    const { app, native } = await signedIn();
    native.update.now = { state: "downloading", version: "1.7.0", received: 100, total: 1000 };
    native.update.onStep = (step) => (step === "cancel" ? { state: "available", version: "1.7.0" } : undefined);
    await toSettings(app);
    await app.waitFor("id:update-cancel");
    await app.press("id:update-cancel");
    await app.waitFor("id:update-download");
    expect(native.steps).toEqual(["cancel"]);
  });

  test("an up-to-date answer and a failed check are shown, and a failed check can be tried again", async () => {
    const { app, native } = await signedIn();
    await toSettings(app);
    native.update.failNext = "check";
    await app.press("id:update-check");
    await app.waitFor("id:update-retry");
    expect(app.texts().some((s) => s.startsWith("Update check failed: network is unreachable"))).toBe(true);
    native.update.onStep = (step) => (step === "check" ? { state: "current", version: "1.6.5" } : undefined);
    await app.press("id:update-retry");
    await app.waitFor("id:update-status");
    expect(app.texts()).toContain("You're up to date (1.6.5)");
    expect(app.shows("id:update-retry")).toBe(false);
  });

  test("a failed download says so and offers to check again", async () => {
    const { app, native } = await signedIn();
    native.update.now = { state: "available", version: "1.7.0" };
    await toSettings(app);
    await app.waitFor("id:update-download");
    native.update.failNext = "download";
    app.onDialog(() => "Download");
    await app.press("id:update-download");
    await app.waitFor("id:update-retry");
    expect(app.texts().some((s) => s.startsWith("Download failed: network is unreachable"))).toBe(true);
  });

  test("the wording is Chinese in Chinese", async () => {
    const { app, native } = await signedIn(PHONE_ZH);
    native.update.now = { state: "available", version: "1.7.0", notes: "更快的重连" };
    await toSettings(app);
    await app.waitFor("id:update-download");
    expect(app.texts()).toContain("1.6.5（17）");
    expect(app.texts()).toContain("发现新版本 1.7.0");
    app.onDialog(() => "取消");
    await app.press("id:update-download");
    expect(app.dialogs()[0].title).toBe("下载更新？");
    expect(app.dialogs()[0].message).toContain("更快的重连");
  });
});

describe("tablet", () => {
  test("the settings column stays within the window and the update rows are reachable", async () => {
    const { app, native } = await signedIn(TABLET);
    native.update.now = { state: "ready", version: "1.7.0" };
    await toSettings(app);
    await app.waitFor("id:update-install");
    const row = app.layout("id:update-install")!;
    expect(row.x).toBeGreaterThanOrEqual(0);
    expect(row.x + row.width).toBeLessThanOrEqual(800);
    expect(row.width).toBeLessThan(800);
  });
});

describe("icons and the mark", () => {
  type Item = { title: string; icon?: string; selectedIcon?: string; svg?: string; selectedSvg?: string };
  const items = (app: Awaited<ReturnType<typeof open>>) => (app.nativeProps("id:tab-bar")?.props as { items: Item[] }).items;
  type Node = { type: string; testID?: string; children?: Node[] };
  const nodes = (app: Awaited<ReturnType<typeof open>>) => {
    const all: Node[] = [];
    const walk = (n: Node) => {
      all.push(n);
      for (const c of n.children ?? []) walk(c);
    };
    for (const n of app.layoutTree() as Node[]) walk(n);
    return all;
  };

  test("each tab shows a Lucide icon above its title, not an SF Symbol name Android has no drawable for", async () => {
    const { app } = await signedIn(PHONE_ZH);
    const bar = items(app);
    expect(bar.map((i) => i.title)).toEqual(["概览", "流向", "设置"]);
    for (const item of bar) {
      // A `symbol` on Android names one of the app's drawables; SF Symbols' names are none, which left the slot empty.
      expect(item.icon).toBeUndefined();
      expect(item.selectedIcon).toBeUndefined();
      for (const svg of [item.svg, item.selectedSvg]) {
        expect(svg?.startsWith("<svg ")).toBe(true);
        expect(svg).toContain("viewBox='0 0 24 24'");
        expect(svg).toContain("stroke='currentColor'");
      }
    }
    expect(bar[0].svg).toContain("M3.34 19a10 10 0 1 1 17.32 0"); // gauge
    expect(bar[1].svg).toContain("<rect width='18' height='18' x='3' y='3' rx='2'/>"); // grid-3x3
    expect(bar[2].svg).toContain("<circle cx='12' cy='12' r='3'/>"); // settings
  });

  test("iOS keeps its SF Symbols, outlined and filled", async () => {
    const { app } = await signedIn({ ...PHONE, platform: "ios" });
    expect(items(app).map(({ icon, selectedIcon, svg }) => ({ icon, selectedIcon, svg }))).toEqual([
      { icon: "gauge.with.dots.needle.33percent", selectedIcon: "gauge.with.dots.needle.67percent", svg: undefined },
      { icon: "square.grid.3x3", selectedIcon: "square.grid.3x3.fill", svg: undefined },
      { icon: "gearshape", selectedIcon: "gearshape.fill", svg: undefined },
    ]);
  });

  test("the overview's mark is the brand SVG, whole inside its box", async () => {
    for (const width of [320, 412]) {
      const { app } = await signedIn({ ...PHONE, width });
      const mark = nodes(app).find((n) => n.testID === "live-mark");
      expect(mark?.type).toBe("image");
      expect(app.layout("id:live-mark")).toMatchObject({ width: 34, height: 34, hidden: false, clipped: false });
      // No canvas draws a mark any more: the tile's outline is the SVG's, the same on every platform.
      expect(nodes(app).some((n) => n.type === "canvas" && /mark/i.test(n.testID ?? ""))).toBe(false);
    }
  });

  test("the privacy notice row ends in a drawn icon, not the ↗ character", async () => {
    const { app } = await signedIn();
    await toSettings(app);
    await app.waitFor("id:settings-privacy");
    expect(app.texts().some((s) => s.includes("↗"))).toBe(false);
    expect(nodes(app).find((n) => n.testID === "settings-privacy-icon")?.type).toBe("image");
    expect(app.layout("id:settings-privacy-icon")).toMatchObject({ width: 17, height: 17, hidden: false, clipped: false });
    // Decorative: the row's label already says where it goes.
    expect(app.accessibility("id:settings-privacy")?.label).toBe("Privacy Notice, Opens the full notice on GitHub in your browser");
    expect(app.accessibility("id:settings-privacy")?.children ?? []).toEqual([]);
  });
});
