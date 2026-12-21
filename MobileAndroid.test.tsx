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
const NOTIFICATIONS = { params: { notificationSettings: true } };
const link = (url: string, key: string) => `dingo://setup?url=${encodeURIComponent(url)}&key=${encodeURIComponent(key)}`;

type Reply = { state: string; version?: string | null; received?: number | null; total?: number | null; error?: string | null; notes?: string | null; code?: string | null };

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
  const actions: unknown[] = [];
  const update: { now: Reply; failNext: string | null; onStep: (step: string) => Reply | void } = {
    now: { state: "idle" },
    failNext: null,
    onStep: () => {},
  };
  /** `productInfo` fails this many more times before it answers. */
  const product = { failures: 0 };
  const request = (req: Record<string, unknown>) => {
    actions.push(req.action);
    if (req.action === "productInfo") {
      if (product.failures > 0) {
        product.failures -= 1;
        return { kind: "error", error: "native is not ready" };
      }
      return { kind: "productInfo", version: "1.6.5", build: "17" };
    }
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
  return { wire, update, product, steps, actions, modules: { "dingo-native": { "Dingo.request": request, "Dingo.androidUpdate": androidUpdate } } };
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

  test("large text puts the fingerprint under the address, whole and inside the window", async () => {
    const LONG = "https://a-rather-long-subdomain.example-service-provider.example.org";
    for (const options of [{ ...PHONE, fontScale: 1.6 }, { ...PHONE_ZH, width: 320, height: 568, fontScale: 1.6 }, { ...PHONE, width: 320, height: 568 }]) {
      const { app } = await signedIn(options, { serverUrl: LONG });
      await toSettings(app);
      const label = app.layout("id:service-fingerprint-label")!;
      expect(label.width).toBeGreaterThan(60);
      await app.press("id:service-change");
      await app.waitFor("id:service-current");
      const url = app.layout("id:service-current-label")!;
      const fp = app.layout("id:service-current-value")!;
      expect(url.width).toBeGreaterThan(options.width * 0.6);
      expect(fp.y).toBeGreaterThanOrEqual(url.y + url.height - 0.5);
      expect(fp.x + fp.width).toBeLessThanOrEqual(options.width + 0.5);
    }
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
    expect(native.actions).not.toContain("setServer");
  });

  test("denial allows retry, a blocked camera opens settings, and photos stay accessible in both languages", async () => {
    for (const [options, allow, settings, photo, denied] of [
      [PHONE, "Allow camera access", "Open settings", "Choose a photo", "Camera access was denied."],
      [PHONE_ZH, "允许使用相机", "打开系统设置", "从相册选图", "相机权限已被拒绝。"],
    ] as const) {
      const native = fakeNative({ account: null });
      const app = await open("./App.tsx", { ...options, host: SCANNER, modules: native.modules });
      await app.waitFor("id:login-scan");
      await app.press("id:login-scan");
      await app.waitFor("id:login-qr-scanner");
      await app.nativeEvent("id:login-qr-scanner", "camera", { state: "prompt" });
      expect(app.accessibility("id:scan-camera")?.label).toBe(allow);
      expect(app.accessibility("id:scan-photo")?.label).toBe(photo);
      expect(app.layout("id:scan-photo")!.height).toBeGreaterThanOrEqual(48);
      await app.press("id:scan-camera");
      await app.setLifecycle("inactive");
      expect(app.nativeProps("id:login-qr-scanner")?.props).toEqual({ active: false });
      await app.setLifecycle("active");
      await app.nativeEvent("id:login-qr-scanner", "error", { reason: "permission" });
      expect(app.texts().join(" ")).toContain(denied);
      expect(app.accessibility("id:scan-camera")?.label).toBe(allow);
      await app.press("id:scan-camera");
      await app.nativeEvent("id:login-qr-scanner", "error", { reason: "blocked" });
      expect(app.accessibility("id:scan-camera")?.label).toBe(settings);
      expect(app.accessibility("id:scan-photo")?.label).toBe(photo);
      expect(app.texts().join(" ")).not.toContain("iOS");
      await app.press("id:scan-camera");
      await app.setLifecycle("background");
      expect(app.nativeProps("id:login-qr-scanner")?.props).toEqual({ active: false });
      await app.setLifecycle("active");
      expect(app.nativeProps("id:login-qr-scanner")?.props).toEqual({ active: true });
      await app.nativeEvent("id:login-qr-scanner", "camera", { state: "ready" });
      expect(app.shows("id:scan-camera")).toBe(false);
      await app.back();
      expect(app.shows("id:login-error")).toBe(false);
    }
  });

  test("photo selection survives background, cancellation and unreadable images without a camera", async () => {
    const { app, native } = await signedIn({ ...TABLET, host: SCANNER });
    await toSettings(app);
    await app.press("id:service-change");
    await app.waitFor("id:service-scan");
    await app.press("id:service-scan");
    await app.waitFor("id:service-qr-scanner");
    await app.nativeEvent("id:service-qr-scanner", "error", { reason: "unavailable" });
    expect(app.accessibility("id:scan-camera")?.label).toBe("Retry camera");
    await app.press("id:scan-photo");
    await app.setLifecycle("background");
    await app.setLifecycle("active");
    await app.nativeEvent("id:service-qr-scanner", "image", { state: "cancelled" });
    expect(app.shows("id:scan-instruction")).toBe(false);
    await app.press("id:scan-photo");
    await app.nativeEvent("id:service-qr-scanner", "image", { state: "unavailable" });
    expect(app.texts().join(" ")).toContain("Couldn't open the photo picker.");
    await app.press("id:scan-photo");
    await app.nativeEvent("id:service-qr-scanner", "image", { state: "reading" });
    expect(app.accessibility("id:scan-photo")?.disabled).toBe(true);
    await app.nativeEvent("id:service-qr-scanner", "image", { state: "invalid" });
    expect(app.texts().join(" ")).toContain("Couldn't read a Dingo setup QR code");
    expect(app.accessibility("id:scan-photo")?.disabled).toBe(false);
    await app.press("id:scan-photo");
    await app.nativeEvent("id:service-qr-scanner", "scan", { link: link("https://vpn.example.net", KEY_A) });
    await app.waitFor("id:service-key");
    expect(app.value("id:service-server")).toBe("vpn.example.net");
    expect(app.value("id:service-key")).toBe(KEY_A);
    expect(app.shows("id:service-qr-scanner")).toBe(false);
    expect(native.actions).not.toContain("setServer");
  });

  test("the shared setup parser rejects a malformed scan and preserves the typed address", async () => {
    const native = fakeNative({ account: null });
    const app = await open("./App.tsx", { ...PHONE, host: SCANNER, modules: native.modules });
    await app.waitFor("id:login-scan");
    await app.clear("id:login-server");
    await app.type("id:login-server", "typed.example.net");
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    await app.nativeEvent("id:login-qr-scanner", "invalid", null);
    expect(app.texts()).toContain("Scan the setup QR code shown by your Dingo server.");
    await app.nativeEvent("id:login-qr-scanner", "scan", { link: link("https://vpn.example.net", "bad") });
    await app.waitFor("id:login-error");
    expect(app.texts()).toContain("Invalid public key. It should be 44 Base64 characters.");
    expect(app.value("id:login-server")).toBe("typed.example.net");
    expect(app.shows("id:login-key")).toBe(false);
  });

  test("large text keeps the camera and photo actions reachable on a narrow screen", async () => {
    const native = fakeNative({ account: null });
    const options = { ...PHONE, width: 320, height: 568, fontScale: 1.6 };
    const app = await open("./App.tsx", { ...options, host: SCANNER, modules: native.modules });
    await app.waitFor("id:login-scan");
    await app.press("id:login-scan");
    await app.waitFor("id:login-qr-scanner");
    await app.nativeEvent("id:login-qr-scanner", "error", { reason: "blocked" });
    for (const id of ["scan-cancel", "scan-camera", "scan-photo"]) {
      const box = app.layout(`id:${id}`)!;
      expect(box.height).toBeGreaterThanOrEqual(48);
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(options.width);
      expect(box.y + box.height).toBeLessThanOrEqual(options.height - options.safeArea.bottom);
    }
    await app.press("id:scan-cancel");
    expect(app.nativeProps("id:login-qr-scanner")).toBeNull();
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

async function delayedSettings() {
  const native = fakeNative();
  const app = await open("./UpdateRaceHarness.tsx", { ...PHONE, modules: native.modules, clock: {} });
  await app.waitFor("id:connect-toggle");
  return { app, native };
}

describe("updates", () => {
  for (const newer of ["check", "refresh"]) {
    test(`a late status cannot overwrite a completed ${newer}`, async () => {
      const { app, native } = await delayedSettings();
      let calls = 0;
      native.update.onStep = () => {
        calls += 1;
        return calls === 1 ? { state: "idle" } : { state: "available", version: "1.7.0" };
      };
      await toSettings(app);
      expect(calls).toBe(1);
      if (newer === "check") {
        await app.press("id:update-check");
      } else {
        await app.keyboard.press("mod+1");
        await app.waitFor("id:connect-toggle");
        await toSettings(app);
      }
      await app.waitFor("id:update-download");
      await app.wait(1500);
      expect(app.shows("id:update-download")).toBe(true);
    });
  }

  test("manifestInvalid replaces native details in English and Chinese", async () => {
    for (const [options, message] of [
      [PHONE, "The signed update manifest could not be verified."],
      [PHONE_ZH, "无法验证已签名的更新清单。"],
    ] as const) {
      const { app, native } = await signedIn(options);
      native.update.now = { state: "error", code: "manifestInvalid", error: "native detail" };
      await toSettings(app);
      await app.waitFor("id:update-retry");
      expect(app.texts()).toContain(message);
      expect(app.texts().some((s) => s.includes("native detail"))).toBe(false);
    }
  });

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

describe("version in Settings", () => {
  for (const failures of [0, 1, 2]) {
    test(`a late product reply after returning to Settings with ${failures} failures retries at most once`, async () => {
      const { app, native } = await delayedSettings();
      native.product.failures = failures;
      const reads = () => native.actions.filter((a) => a === "productInfo").length;
      await toSettings(app);
      await app.waitUntil(() => reads() === 1);
      await app.keyboard.press("mod+1");
      await app.waitFor("id:connect-toggle");
      await toSettings(app);
      expect(reads()).toBe(1);
      await app.wait(3000);
      expect(reads()).toBe(failures === 0 ? 1 : 2);
      expect(app.texts().includes("1.6.5 (17)")).toBe(failures < 2);
    });
  }

  test("a failed first read is not final: showing Settings again reads it, and a failure never retries on its own", async () => {
    const native = fakeNative();
    native.product.failures = 1;
    const app = await open("./App.tsx", { ...PHONE, modules: native.modules });
    await app.waitFor("id:connect-toggle");
    await toSettings(app);
    await app.waitUntil(() => native.actions.filter((a) => a === "productInfo").length === 1);
    await app.wait(1500);
    // Failed, and nothing asks again by itself.
    expect(native.actions.filter((a) => a === "productInfo")).toHaveLength(1);
    expect(app.texts()).not.toContain("1.6.5 (17)");

    // Leaving and coming back asks again, and the version shows.
    await app.keyboard.press("mod+1");
    await app.waitFor("id:connect-toggle");
    await toSettings(app);
    await app.waitUntil(() => app.texts().includes("1.6.5 (17)"));
    expect(native.actions.filter((a) => a === "productInfo")).toHaveLength(2);

    // Known now: it is not asked for again.
    await app.keyboard.press("mod+1");
    await app.waitFor("id:connect-toggle");
    await toSettings(app);
    expect(native.actions.filter((a) => a === "productInfo")).toHaveLength(2);
  });
});

describe("update failures and a turned-down install", () => {
  test("a cancelled install is not a failure: the update stays downloaded, it says so, and Install is the retry", async () => {
    const { app, native } = await signedIn();
    native.update.now = { state: "ready", version: "1.7.0", code: "installCancelled" };
    await toSettings(app);
    await app.waitFor("id:update-install");
    expect(app.shows("id:update-retry")).toBe(false);
    expect(app.texts()).toContain("Installation was cancelled.");
    expect(app.texts().some((s) => s.includes("Install failed"))).toBe(false);

    native.update.onStep = (step) => (step === "install" ? { state: "installing", version: "1.7.0" } : undefined);
    app.onDialog(() => "Install update");
    await app.press("id:update-install");
    await app.waitUntil(() => native.steps.includes("install"));
    expect(app.texts()).toContain("Installing 1.7.0…");
    expect(app.texts()).not.toContain("Installation was cancelled.");
  });

  test("a cancelled install and a coded failure are worded in the language of the page, not native's English", async () => {
    for (const [options, cancelled, storage, english] of [
      [PHONE, "Installation was cancelled.", "Not enough storage space to install the update.", "Not enough storage space (native)"],
      [PHONE_ZH, "安装已取消。", "存储空间不足，无法安装更新。", "Not enough storage space (native)"],
    ] as const) {
      const { app, native } = await signedIn(options);
      native.update.now = { state: "ready", version: "1.7.0", code: "installCancelled" };
      await toSettings(app);
      await app.waitFor("id:update-install");
      expect(app.texts()).toContain(cancelled);

      // A fresh page: the state is read when Settings is shown.
      const failed = await signedIn(options);
      failed.native.update.now = { state: "error", version: "1.7.0", error: english, code: "installStorage" };
      await toSettings(failed.app);
      await failed.app.waitFor("id:update-retry");
      expect(failed.app.texts()).toContain(storage);
      expect(failed.app.texts().some((s) => s.includes(english))).toBe(false);
    }
  });

  test("a failure with a code Dingo does not know falls back to native's own words for the step", async () => {
    const { app, native } = await signedIn();
    native.update.now = { state: "error", error: "Something new broke", code: "fromTheFuture" };
    await toSettings(app);
    await app.waitFor("id:update-retry");
    expect(app.texts().some((s) => s.startsWith("Update check failed: Something new broke"))).toBe(true);
  });
});

describe("notifications", () => {
  test("the section is Android's, and only when the host registers the component", async () => {
    for (const [options, mounted] of [
      [{ ...PHONE, host: NOTIFICATIONS }, true],
      [PHONE, false],
      [{ ...PHONE, host: { params: { notificationSettings: false } } }, false],
      [{ ...PHONE, platform: "ios", host: NOTIFICATIONS }, false],
    ] as const) {
      const { app } = await signedIn(options);
      await toSettings(app);
      expect(app.nativeProps("id:notification-state")?.name ?? null).toBe(mounted ? "dingo.notification-settings" : null);
      expect(app.shows("id:settings-notifications")).toBe(false);
      expect(app.shows("id:notification-open")).toBe(false);
    }
  });

  test("it appears only when native reports notifications off, opens the system page, and goes away when they are on again", async () => {
    for (const [options, title, footer, label] of [
      [PHONE, "Notifications", "Notifications are off, so the connection status and update notices are not shown. The VPN is not affected.", "Turn on in system settings"],
      [PHONE_ZH, "通知", "通知已关闭，连接状态和更新提示不会显示。VPN 不受影响。", "在系统设置中开启通知"],
    ] as const) {
      const { app } = await signedIn({ ...options, host: NOTIFICATIONS });
      await toSettings(app);
      await app.waitFor("id:notification-state");
      expect(app.nativeProps("id:notification-state")?.props).toEqual({});
      // Nothing is shown before native says, and nothing while notifications are on.
      expect(app.shows("id:settings-notifications")).toBe(false);
      await app.nativeEvent("id:notification-state", "state", { enabled: true });
      expect(app.shows("id:settings-notifications")).toBe(false);

      // Off: the section and its one row appear, worded in the page's language, beside the update section.
      await app.nativeEvent("id:notification-state", "state", { enabled: false });
      await app.waitFor("id:settings-notifications");
      expect(app.texts()).toContain(title);
      expect(app.texts()).toContain(footer);
      expect(app.accessibility("id:notification-open")?.label).toBe(label);
      expect(app.shows("id:settings-update")).toBe(true);

      // The row is the user's own press to open the system page; the component stays mounted to hear back.
      await app.press("id:notification-open");
      expect(app.nativeProps("id:notification-state")?.name).toBe("dingo.notification-settings");

      // Back from system settings with notifications on: the section goes away.
      await app.setLifecycle("background");
      await app.setLifecycle("active");
      await app.nativeEvent("id:notification-state", "state", { enabled: true });
      expect(app.shows("id:settings-notifications")).toBe(false);

      // Turned off again later: the mounted component reports it and the section returns.
      await app.nativeEvent("id:notification-state", "state", { enabled: false });
      await app.waitFor("id:settings-notifications");
      expect(app.shows("id:notification-open")).toBe(true);
    }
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
