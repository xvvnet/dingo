// `nsh test`: where engine resources are downloaded from. Settings offers Dingo or direct on all four clients; a fake
// native module stands in for the stored choice, and its failures are shown without claiming a choice it does not hold.

import { describe, expect, open, test } from "nsh/test";

const GET = "Dingo.getEngineResourceSource";
const SET = "Dingo.setEngineResourceSource";

type Fail = { get?: boolean; set?: boolean };

function fakeNative(stored = "dingo", fail: Fail = {}) {
  const state = { stored, fail, writes: [] as string[] };
  const wire = { configured: true, account: "me@example.com", state: "disconnected", uploaded: 0, downloaded: 0, connectedAt: null, revision: 3, error: null };
  return {
    state,
    modules: {
      "dingo-native": {
        "Dingo.request": () => ({ kind: "snapshot", snapshot: wire }),
        [GET]: () => {
          if (state.fail.get) throw new Error("no store");
          return state.stored;
        },
        [SET]: (source: string) => {
          state.writes.push(source);
          if (state.fail.set) throw new Error("no store");
          state.stored = source;
        },
      },
    },
  };
}

type App = Awaited<ReturnType<typeof open>>;

const picker = (id: string) => `id:engine-resources-picker-${id}`;

for (const platform of ["macos", "windows"] as const) {
  describe(`${platform}: engine resources in settings`, () => {
    const settings = async (native: ReturnType<typeof fakeNative>, locale = "en-US") => {
      const app = await open("./App.tsx", { platform, width: 380, height: 520, locale, modules: native.modules });
      await app.waitFor("id:connect-toggle");
      await app.press("id:open-settings");
      await app.waitFor(picker("dingo"));
      return app;
    };
    const selected = (app: App) => ["dingo", "direct"].filter((id) => app.accessibility(picker(id))?.selected);

    test("Dingo is chosen by default, and choosing direct stores it", async () => {
      const native = fakeNative();
      const app = await settings(native);
      await app.waitUntil(() => selected(app).join() === "dingo");
      expect(app.accessibility("id:engine-resources-picker")?.label).toBe("Engine Resources");
      expect(app.accessibility(picker("direct"))?.label).toBe("Direct");
      await app.press(picker("direct"));
      await app.waitUntil(() => selected(app).join() === "direct");
      expect(native.state.writes).toEqual(["direct"]);
    });

    test("the stored choice is shown, in Chinese too", async () => {
      const app = await settings(fakeNative("direct"), "zh-CN");
      await app.waitUntil(() => selected(app).join() === "direct");
      expect(app.accessibility("id:engine-resources-picker")?.label).toBe("引擎资源下载");
      expect(app.accessibility(picker("direct"))?.label).toBe("直连");
    });

    test("a failed save keeps the stored choice and says so", async () => {
      const native = fakeNative("dingo", { set: true });
      const app = await settings(native);
      await app.waitUntil(() => selected(app).join() === "dingo");
      await app.press(picker("direct"));
      await app.waitFor("id:engine-resources-error");
      expect(app.texts()).toContain("Couldn't save the engine resources setting.");
      expect(selected(app)).toEqual(["dingo"]);
    });

    test("a failed read claims no choice and says so", async () => {
      const app = await settings(fakeNative("direct", { get: true }));
      await app.waitFor("id:engine-resources-error");
      expect(app.texts()).toContain("Couldn't read the engine resources setting.");
      expect(selected(app)).toEqual([]);
    });
  });
}

for (const platform of ["ios", "android"] as const) {
  describe(`${platform}: engine resources in settings`, () => {
    const settings = async (native: ReturnType<typeof fakeNative>, locale = "en-US") => {
      const app = await open("./App.tsx", { platform, width: 390, height: 844, locale, modules: native.modules });
      await app.waitFor("id:connect-toggle");
      await app.keyboard.press("mod+3");
      await app.waitFor("id:settings-engine-resources");
      return app;
    };
    const row = (app: App) => app.accessibility("id:settings-engine-resources")?.label;
    const checks = (app: App) => ["dingo", "direct"].filter((id) => app.shows(`id:engine-resources-check-${id}`));

    test("the row opens the two choices, Dingo checked by default; choosing direct stores it", async () => {
      const native = fakeNative();
      const app = await settings(native);
      await app.waitUntil(() => row(app) === "Engine Resources, Dingo");
      await app.press("id:settings-engine-resources");
      await app.waitFor("id:engine-resources-picker");
      expect(checks(app)).toEqual(["dingo"]);
      await app.press(picker("direct"));
      await app.waitUntil(() => checks(app).join() === "direct");
      expect(native.state.writes).toEqual(["direct"]);
    });

    test("a failed save keeps the check where it was and says so", async () => {
      const app = await settings(fakeNative("dingo", { set: true }));
      await app.press("id:settings-engine-resources");
      await app.waitUntil(() => checks(app).join() === "dingo");
      await app.press(picker("direct"));
      await app.waitUntil(() => app.texts().includes("Couldn't save the engine resources setting."));
      expect(checks(app)).toEqual(["dingo"]);
    });

    test("a failed read checks nothing and says so", async () => {
      const app = await settings(fakeNative("direct", { get: true }));
      expect(row(app)).toBe("Engine Resources, —");
      await app.press("id:settings-engine-resources");
      await app.waitUntil(() => app.texts().includes("Couldn't read the engine resources setting."));
      expect(checks(app)).toEqual([]);
    });
  });
}
