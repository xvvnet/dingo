import { expect, open, test } from "nsh/test";
import { SPACE } from "./src/mobile/theme";

test("Android notification settings occupy a section only while notifications are off", async () => {
  const app = await open("./App.tsx", {
    platform: "android", width: 412, height: 915,
    host: { params: { notificationSettings: true } },
    modules: {
      "dingo-native": {
        "Dingo.request": () => ({
          kind: "snapshot",
          snapshot: { configured: true, account: "me@example.com", state: "disconnected", revision: 3, uploaded: 0, downloaded: 0 },
        }),
        "Dingo.androidUpdate": () => ({ state: "idle" }),
      },
    },
  });
  await app.waitFor("id:connect-toggle");
  await app.keyboard.press("mod+3");
  await app.waitFor("id:notification-state");

  function expectGap(above: string, below: string) {
    const upper = app.layout(`id:${above}`)!;
    const lower = app.layout(`id:${below}`)!;
    expect(lower.y - (upper.y + upper.height)).toBe(SPACE.section);
  }

  expectGap("settings-engine-resources", "settings-update");
  await app.nativeEvent("id:notification-state", "state", { enabled: true });
  expectGap("settings-engine-resources", "settings-update");

  await app.nativeEvent("id:notification-state", "state", { enabled: false });
  await app.waitFor("id:notification-open");
  expectGap("settings-engine-resources", "settings-notifications");
  expectGap("settings-notifications", "settings-update");
  await app.press("id:notification-open");
  await app.setLifecycle("background");
  await app.setLifecycle("active");
  await app.nativeEvent("id:notification-state", "state", { enabled: true });
  expect(app.shows("id:settings-notifications")).toBe(false);
  expectGap("settings-engine-resources", "settings-update");
});
