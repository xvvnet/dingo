// `nsh test`: the overview, flow, day and connection pages of the iPhone and iPad client laid out at the widths an
// iPad mini window takes (Split View and Stage Manager, portrait and landscape) and a phone's, in both languages.
// What matters: the layout follows the width the page has, not the screen; nothing leaves the window; charts keep
// their proportions and line up; and the connection flow is a page of its own that scrolls as one.

import { describe, expect, open, test } from "nsh/test";
import type { App } from "nsh/test";

// A synthetic Ed25519 public key (32 bytes, standard base64); every address and account here is synthetic.
const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const WIDTHS = [320, 375, 600, 744, 1024, 1133] as const;
const LOCALES = ["zh-CN", "en-US"] as const;

const now = Date.now();
const today = new Date(now);
const ROWS = Array.from({ length: 12 }, (_, i) => ({
  id: `r${i}`,
  startedAt: now - 60_000 - i * 1000,
  endedAt: i % 3 === 0 ? 0 : now - 5000 - i * 1000,
  domain: `host-${i}.a-rather-long-domain-name.example.org`,
  rule: i % 2 ? "DOMAIN-SUFFIX" : "MATCH",
  policy: i % 2 ? "Proxy" : "Direct",
  outbound: `node-${i % 3}`,
  uploaded: 1000 * i,
  downloaded: 200_000 * (i + 1),
  count: 1,
}));
const HOURS = Array.from({ length: 10 }, (_, i) => ({
  at: new Date(today.getFullYear(), today.getMonth(), today.getDate(), i).getTime(),
  uploaded: 1024 * (i + 1),
  downloaded: 1024 * 1024 * (i + 1),
}));

function modules() {
  const wire: Record<string, unknown> = {
    configured: true,
    account: "me@example.com",
    state: "connected",
    uploaded: 1024,
    downloaded: 4096,
    connectedAt: now - 60_000,
    revision: 3,
    error: null,
    serverUrl: "https://dingo.example.com",
    serverKey: KEY,
    hasDefaultServer: true,
    isCustomServer: false,
    flows: ROWS,
    hours: HOURS,
  };
  const request = (json: string): string => {
    const req = JSON.parse(json) as Record<string, unknown>;
    if (req.action === "productInfo") return JSON.stringify({ ok: true, version: "1.6.1", build: "42" });
    return JSON.stringify(wire);
  };
  return { "dingo-native": { "Dingo.request": request } };
}

async function launch(width: number, locale: string, options: Record<string, unknown> = {}) {
  const height = width > 900 ? 744 : 1133;
  const app = await open("./App.tsx", { platform: "ios", width, height, locale, modules: modules(), ...options });
  await app.waitFor("id:connect-toggle");
  return app;
}

function box(app: App, id: string) {
  const b = app.layout(`id:${id}`);
  expect(b).toBeTruthy();
  return b!;
}

function inside(app: App, width: number, ids: readonly string[]) {
  for (const id of ids) {
    const b = box(app, id);
    expect(b.x).toBeGreaterThanOrEqual(0);
    expect(b.x + b.width).toBeLessThanOrEqual(width + 0.5);
  }
}

describe("overview", () => {
  for (const locale of LOCALES)
    for (const width of WIDTHS)
      test(`${locale} at ${width}pt: the figures sit beside the live card only with the room, and the rates never overlap`, async () => {
        const app = await launch(width, locale);
        inside(app, width, ["live-card", "rate-down", "rate-up", "rate-peak", "live-wave", "wave-range", "overview-traffic", "traffic-month"]);
        const card = box(app, "live-card");
        const traffic = box(app, "overview-traffic");
        const columns = box(app, "overview-columns");
        if (columns.width >= 680) expect(traffic.x).toBeGreaterThanOrEqual(card.x + card.width);
        else expect(traffic.y).toBeGreaterThanOrEqual(card.y + card.height);
        // The big rate and its captions share a line or stack; either way they do not cross.
        const down = box(app, "rate-down");
        const up = box(app, "rate-up");
        expect(up.x >= down.x + down.width - 0.5 || up.y >= down.y + down.height - 0.5).toBe(true);
        // The waveform keeps about the card's proportion.
        const wave = box(app, "live-wave");
        expect(wave.height).toBeGreaterThanOrEqual(128);
        expect(wave.height).toBeLessThanOrEqual(184);
        expect(wave.width / wave.height).toBeGreaterThan(2);
      });

  test("a window resized from full width to a narrow split and back re-flows by the width it has", async () => {
    const app = await launch(1133, "zh-CN");
    const beside = () => box(app, "overview-traffic").x > box(app, "live-card").x + box(app, "live-card").width - 1;
    expect(beside()).toBe(true);
    await app.setViewport(320, 744);
    expect(beside()).toBe(false);
    inside(app, 320, ["live-card", "overview-traffic", "rate-peak"]);
    await app.setViewport(744, 1133);
    expect(beside()).toBe(true);
  });
});

describe("flow", () => {
  for (const locale of LOCALES)
    for (const width of WIDTHS)
      test(`${locale} at ${width}pt: the heat maps fill their card evenly, cells big enough to tap`, async () => {
        const app = await launch(width, locale);
        await app.keyboard.press("mod+2");
        await app.waitFor("id:flow-week");
        inside(app, width, ["flow-heat", "flow-week", "flow-totals", "flow-connections"]);
        const week = box(app, "flow-week");
        const first = box(app, "flow-cell-0-0");
        const last = box(app, "flow-cell-6-23");
        // The 24 hours share the row evenly and end at the grid's edge.
        expect(Math.abs(last.x + last.width - (week.x + week.width))).toBeLessThan(1.5);
        expect(Math.abs(box(app, "flow-cell-3-12").width - first.width)).toBeLessThan(1);
        expect(first.height).toBeGreaterThanOrEqual(22);
        expect(first.height).toBeLessThanOrEqual(30);
        // Side by side from an iPad's full width, stacked below it.
        const heat = box(app, "flow-heat");
        const totals = box(app, "flow-totals");
        if (box(app, "flow-columns").width >= 760) expect(totals.x).toBeGreaterThanOrEqual(heat.x + heat.width);
        else expect(totals.y).toBeGreaterThanOrEqual(heat.y + heat.height);

        await app.press("id:flow-view-month");
        const day = box(app, "flow-day-0");
        expect(day.height).toBeGreaterThanOrEqual(36);
        expect(day.height).toBeLessThanOrEqual(58);
        expect(Math.abs(box(app, "flow-day-6").x + box(app, "flow-day-6").width - (box(app, "flow-month").x + box(app, "flow-month").width))).toBeLessThan(1.5);
      });

  test("a day's hours show download and upload apart once there is room", async () => {
    const lead = (new Date(today.getFullYear(), today.getMonth(), 1).getDay() + 6) % 7;
    for (const width of [320, 744]) {
      const app = await launch(width, "en-US");
      await app.keyboard.press("mod+2");
      await app.press("id:flow-view-month");
      await app.press(`id:flow-day-${lead + today.getDate() - 1}`);
      await app.waitFor("id:day-hour-0");
      inside(app, width, ["day-total", "day-hour-0", "day-hour-9"]);
      expect(app.shows("id:day-hour-0-down")).toBe(width >= 600);
    }
  });
});

describe("connection flow", () => {
  for (const locale of LOCALES)
    for (const width of WIDTHS)
      test(`${locale} at ${width}pt: a native page with touch-sized controls, the graph and the list within the window`, async () => {
        const app = await launch(width, locale);
        await app.keyboard.press("mod+2");
        await app.press("id:flow-connections");
        await app.waitFor("id:mobile-connections");
        inside(app, width, ["flow-search", "flow-range", "flow-dim", "flow-metric", "flow-summary", "flow-canvas", "flow-row-r0"]);
        for (const id of ["flow-range-5m", "flow-dim-domain", "flow-metric-count"]) expect(box(app, id).height).toBeGreaterThanOrEqual(30);
        expect(box(app, "flow-search").height).toBeGreaterThanOrEqual(36);
        const canvas = box(app, "flow-canvas");
        expect(canvas.height).toBeGreaterThanOrEqual(220);
        expect(canvas.height).toBeLessThanOrEqual(420);
        // The summary keeps its line beside the metric, whatever the language.
        expect(Math.abs(box(app, "flow-summary").y - box(app, "flow-metric").y)).toBeLessThan(20);
      });

  test("the page scrolls as one, so the list below the graph is reached by scrolling the page", async () => {
    const app = await launch(375, "zh-CN", { height: 667 });
    await app.keyboard.press("mod+2");
    await app.press("id:flow-connections");
    await app.waitFor("id:mobile-connections");
    const before = box(app, "flow-canvas").y;
    await app.scroll("id:mobile-connections", 300);
    expect(box(app, "flow-canvas").y).toBeLessThan(before - 100);
  });

  test("search, dimension and metric still narrow and switch the graph; the path clears", async () => {
    const app = await launch(744, "en-US");
    await app.keyboard.press("mod+2");
    await app.press("id:flow-connections");
    await app.waitFor("id:flow-row-r1");
    await app.type("id:flow-search", "host-11");
    await app.waitUntil(() => !app.shows("id:flow-row-r1"));
    expect(app.shows("id:flow-row-r11")).toBe(true);
    expect(app.shows("id:flow-clear")).toBe(true);
    await app.press("id:flow-clear");
    await app.waitFor("id:flow-row-r1");
    expect(app.value("id:flow-search")).toBe("");
    await app.press("id:flow-dim-domain");
    const label = () => app.accessibility("id:flow-canvas")?.label ?? "";
    expect(label()).toContain("Domain");
    const byBytes = label();
    await app.press("id:flow-metric-count");
    expect(label()).not.toBe(byBytes);
  });

  test("in the dark the page follows the system while the graph keeps its own paper", async () => {
    const app = await launch(744, "zh-CN", { colorScheme: "dark" });
    await app.keyboard.press("mod+2");
    await app.press("id:flow-connections");
    await app.waitFor("id:mobile-connections");
    expect(app.viewStyle("id:mobile-connections")?.backgroundColor?.toLowerCase()).toMatch(/^#000000(ff)?$/);
    expect(app.viewStyle("id:flow-graph")?.backgroundColor?.toLowerCase()).toMatch(/^#e9e9ee(ff)?$/);
  });
});
