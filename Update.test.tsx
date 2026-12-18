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

async function windowsApp(windowsUpdate: (action: string) => string, offered: Record<string, unknown> = found) {
  const calls: string[] = [];
  const wire = { configured: true, account: "me@example.com", state: "disconnected", uploaded: 0, downloaded: 0, connectedAt: null, revision: 3, reporting: false, error: null };
  const app = await open("./App.tsx", {
    ...WINDOW,
    modules: {
      "dingo-native": {
        "Dingo.request": () => JSON.stringify(wire),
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
    const { app, calls } = await windowsApp(() => JSON.stringify({ ok: true }));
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
    const { app, calls } = await windowsApp(() => JSON.stringify({ ok: false, error: `disk full ${++n}` }));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "disk full 1"));
    expect(calls).toEqual(["download"]);
  });

  test("an answer that is not JSON is a failure too", async () => {
    const { app } = await windowsApp(() => "oops");
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "ownload") && !has(app.texts(), "downloaded"));
  });

  test("anything but a Windows .zip still goes to its page", async () => {
    const { app, calls } = await windowsApp(() => JSON.stringify({ ok: true }), { ...found, url: "https://example.com/Dingo.dmg" });
    await app.press(SEL.update);
    await app.waitUntil(() => has(app.texts(), "1.1.0"));
    await app.press(SEL.update);
    await app.waitUntil(() => app.openedUrls().length === 1);
    expect(calls).toEqual([]);
  });
});
