// `nsh test`: the Windows update flow. NSH checks the signed manifest; native (`Dingo.windowsUpdate`) downloads and installs.

import { describe, expect, open, test } from "nsh/test";

const SEL = {
  openSettings: "id:open-settings",
  update: "id:update-action",
  updateNotice: "id:update-notice",
  noticeRestart: "id:update-notice-restart",
} as const;

const WINDOW = { platform: "windows", width: 410, height: 540, locale: "en-US" } as const;
const version = { version: "1.0.0", build: 1, nshVersion: "0.10.0", packages: false };
// NSH reports `canInstall: false` for an install under Program Files.
const found = { version: "1.1.0", notes: "Fixes", url: "https://example.com/Dingo-windows-x86_64.zip", canInstall: false, shell: false };

function has(texts: string[], part: string): boolean {
  return texts.some((t) => t.includes(part));
}

type WindowsUpdateReply = { ok: boolean; error?: string | null };

async function windowsApp(windowsUpdate: (action: string) => WindowsUpdateReply, offered: Record<string, unknown> = found) {
  const calls: string[] = [];
  const wire = { configured: true, account: "me@example.com", state: "disconnected", uploaded: 0, downloaded: 0, connectedAt: null, revision: 3, reporting: false, error: null };
  const app = await open("./App.tsx", {
    ...WINDOW,
    modules: {
      "dingo-native": {
        "Dingo.request": () => ({ kind: "snapshot", snapshot: wire }),
        "Dingo.windowsUpdate": (action: string) => {
          calls.push(action);
          return windowsUpdate(action);
        },
      },
      "nsh/updater": {
        shellInfo: version,
        checkForUpdate: () => offered,
        downloadUpdate: () => {
          calls.push("nsh-download");
        },
        installAndRestart: () => {
          calls.push("nsh-install");
        },
      } as never,
    },
  });
  await app.waitFor(SEL.openSettings);
  await app.press(SEL.openSettings);
  await app.waitFor(SEL.update);
  return { app, calls };
}

describe("Windows updates", () => {
  test("a signed .zip is offered as installable, downloaded and installed by native", async () => {
    const { app, calls } = await windowsApp(() => ({ ok: true }));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    expect(app.openedUrls()).toEqual([]);

    await app.press(SEL.update);
    await app.waitUntil(() => calls.includes("download"));
    await app.waitUntil(() => has(app.texts(), "downloaded"));

    await app.press(SEL.update);
    await app.waitUntil(() => calls.includes("install"));
    expect(calls).toEqual(["download", "install"]);
    expect(app.openedUrls()).toEqual([]);
  });

  test("a failed native download is shown with its reason and can be retried", async () => {
    let n = 0;
    const { app, calls } = await windowsApp(() => ({ ok: false, error: `disk full ${++n}` }));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "disk full 1"));
    expect(calls).toEqual(["download"]);
  });

  test("a malformed native reply is a failure too", async () => {
    const { app } = await windowsApp(() => "oops" as unknown as WindowsUpdateReply);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "ownload") && !has(app.texts(), "downloaded"));
  });

  test("a failed native reply without detail still reports a failure", async () => {
    const { app } = await windowsApp(() => ({ ok: false }));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "ownload") && !has(app.texts(), "downloaded"));
  });

  test("anything but a Windows .zip still goes to its page", async () => {
    const { app, calls } = await windowsApp(() => ({ ok: true }), { ...found, url: "https://example.com/Dingo.dmg" });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    await app.press(SEL.update);
    await app.waitUntil(() => app.openedUrls().length === 1);
    expect(calls).toEqual([]);
  });
});

describe("update source", () => {
  const SERVER = "https://dingo.example.com";
  const FEED = `${SERVER}/v1/updates/latest.json`;
  const MAC = { platform: "macos", width: 410, height: 540, locale: "en-US" } as const;
  const macFound = { version: "1.1.0", notes: "Fixes", url: "https://github.com/xvvnet/dingo/releases/download/v1.1.0/Dingo-1.1.0-macos-aarch64.tar.gz", canInstall: true, shell: false };

  type Options = { url?: string; locale?: string };

  async function sourceApp(window: typeof MAC | typeof WINDOW, serverUrl: string, check: (options: Options) => unknown) {
    const asked: Options[] = [];
    const steps: string[] = [];
    const wire = { configured: true, account: "me@example.com", state: "disconnected", uploaded: 0, downloaded: 0, connectedAt: null, revision: 3, reporting: false, error: null, serverUrl, serverKey: "k" };
    const app = await open("./App.tsx", {
      ...window,
      modules: {
        "dingo-native": {
          "Dingo.request": () => ({ kind: "snapshot", snapshot: wire }),
          "Dingo.windowsUpdate": (action: string) => {
            steps.push(action);
            return { ok: true };
          },
        },
        "nsh/updater": {
          shellInfo: version,
          checkForUpdate: (options: Options) => {
            asked.push(options);
            return check(options);
          },
          downloadUpdate: () => {},
          installAndRestart: () => {},
        } as never,
      },
    });
    await app.waitFor(SEL.openSettings);
    await app.press(SEL.openSettings);
    await app.waitFor(SEL.update);
    return { app, asked, steps };
  }

  test("with a Dingo server the manifest is asked of that server", async () => {
    const { app, asked } = await sourceApp(MAC, SERVER, () => macFound);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    expect(asked).toEqual([{ locale: "en", url: FEED }]);
  });

  test("a server that cannot answer is an error, never a second try at the official feed", async () => {
    const { app, asked } = await sourceApp(MAC, SERVER, () => {
      throw new Error("HTTP 502");
    });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "HTTP 502"));
    expect(asked).toEqual([{ locale: "en", url: FEED }]);
  });

  test("a feed that fails its signature is an error too", async () => {
    const { app, asked } = await sourceApp(MAC, SERVER, () => {
      throw new Error("manifest signature does not verify");
    });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "signature"));
    expect(asked).toEqual([{ locale: "en", url: FEED }]);
    expect(has(app.texts(), "1.1.0")).toBe(false);
  });

  test("a server that says there is no update is believed", async () => {
    const { app, asked } = await sourceApp(MAC, SERVER, () => null);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "up to date"));
    expect(asked).toEqual([{ locale: "en", url: FEED }]);
  });

  test("without a Dingo server the official feed is used as before", async () => {
    const { app, asked } = await sourceApp(MAC, "", () => macFound);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    expect(asked).toEqual([{ locale: "en" }]);
  });

  test("a server under a path prefix keeps it, and a trailing slash is dropped", async () => {
    const { app, asked } = await sourceApp(MAC, "https://example.com/dingo/", () => macFound);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    expect(asked).toEqual([{ locale: "en", url: "https://example.com/dingo/v1/updates/latest.json" }]);
  });

  test("Windows asks the same server and installs the setup program too", async () => {
    const setup = { ...found, url: "https://github.com/xvvnet/dingo/releases/download/v1.1.0/Dingo-1.1.0-windows-x64-setup.exe" };
    const { app, asked, steps } = await sourceApp(WINDOW, SERVER, () => setup);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    expect(asked).toEqual([{ locale: "en", url: FEED }]);
    await app.press(SEL.update);
    await app.waitUntil(() => steps.includes("download"));
    expect(app.openedUrls()).toEqual([]);
  });

  test("Windows tidies what an earlier update staged once it is up to date", async () => {
    const { app, asked, steps } = await sourceApp(WINDOW, SERVER, () => null);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "up to date"));
    await app.waitUntil(() => steps.includes("cleanup"));
    expect(asked).toEqual([{ locale: "en", url: FEED }]);
  });

  test("Windows without a server asks the official feed", async () => {
    const { app, asked } = await sourceApp(WINDOW, "", () => found);
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    expect(asked).toEqual([{ locale: "en" }]);
  });
});
