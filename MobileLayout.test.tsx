// `nsh test`: the overview, flow, day and connection pages of the iPhone and iPad client laid out at the widths an
// iPad mini window takes (Split View and Stage Manager, portrait and landscape) and a phone's, in both languages.
// What matters: the layout follows the width the page has, not the screen; nothing leaves the window; charts keep
// their proportions and line up; and the connection flow is a page of its own that scrolls as one.

import { describe, expect, open, test } from "nsh/test";
import type { App } from "nsh/test";
import { concentric, RADIUS, SPACE, TRACK_PADDING } from "./src/mobile/theme";
import { FONT_SIZE } from "./src/ui/tokens";
import { value } from "./src/ui/palette";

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

function modules(flows: readonly Record<string, unknown>[] = ROWS) {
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
    flows,
    hours: HOURS,
  };
  const request = (req: Record<string, unknown>) => {
    if (req.action === "productInfo") return { kind: "productInfo", version: "1.6.1", build: "42" };
    return { kind: "snapshot", snapshot: wire };
  };
  return { "dingo-native": { "Dingo.request": request } };
}

/** The native side with no account: the sign-in page, with an error to show if one is given. */
function signedOut(error: string | null = null) {
  const wire = { configured: false, account: null, state: "disconnected", uploaded: 0, downloaded: 0, revision: 0, error, hours: [], flows: [] };
  return { "dingo-native": { "Dingo.request": () => ({ kind: "snapshot", snapshot: wire }) } };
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

const corners = (radius: number) => [radius, radius, radius, radius];

/** A color of the theme as a view or a span reports it: `#rrggbbaa`, lower case. */
function seen(css: string): string {
  const m = css.startsWith("#") ? [1, 3, 5].map((i) => parseInt(css.slice(i, i + 2), 16)) : css.match(/[\d.]+/g)!.map(Number);
  const a = css.startsWith("#") ? 1 : (m[3] ?? 1);
  return "#" + [m[0], m[1], m[2], Math.round(a * 255)].map((n) => Math.round(n).toString(16).padStart(2, "0")).join("");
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
        // Layout lays cells out on whole points, so equal cells may differ by one.
        expect(Math.abs(box(app, "flow-cell-3-12").width - first.width)).toBeLessThanOrEqual(1);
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
    expect(app.accessibility("id:flow-search")?.label).toBe("Search");
    expect(app.shows("id:flow-search-clear")).toBe(false);
    await app.type("id:flow-search", "host-11");
    expect(app.accessibility("id:flow-search-clear")?.label).toBe("Clear");
    expect(box(app, "flow-search-clear").height).toBeGreaterThanOrEqual(44);
    await app.press("id:flow-search-clear");
    expect(app.value("id:flow-search")).toBe("");
    expect(app.shows("id:flow-search-clear")).toBe(false);
    await app.keyboard.press("z");
    expect(app.value("id:flow-search")).toBe("z");
    await app.clear("id:flow-search");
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

  test("in the dark the graph sits on the dark card, not on a light paper; in the light, on the white card", async () => {
    const dark = await launch(744, "zh-CN", { colorScheme: "dark" });
    await dark.keyboard.press("mod+2");
    await dark.press("id:flow-connections");
    await dark.waitFor("id:mobile-connections");
    expect(dark.viewStyle("id:mobile-connections")?.backgroundColor?.toLowerCase()).toMatch(/^#000000(ff)?$/);
    expect(dark.viewStyle("id:flow-graph")?.backgroundColor?.toLowerCase()).toMatch(/^#1c1c1e(ff)?$/);
    const light = await launch(744, "zh-CN", { colorScheme: "light" });
    await light.keyboard.press("mod+2");
    await light.press("id:flow-connections");
    await light.waitFor("id:mobile-connections");
    expect(light.viewStyle("id:flow-graph")?.backgroundColor?.toLowerCase()).toMatch(/^#ffffff(ff)?$/);
    // The graph's card is a whole card: the large radius of every other card, the page's margin around it.
    expect(dark.viewStyle("id:flow-graph")?.cornerRadii).toEqual(corners(RADIUS.card));
    expect(box(dark, "flow-graph").x).toBe(SPACE.page);
  });

  test("a step chip of the path writes its label in the page's ink, 4.5:1 on its wash over the page and over a card, in both appearances", async () => {
    // The accent as text is 4.25:1 on this wash over the page in the light; the ink is far over it, and the cross keeps the accent as a mark.
    const lin = (v: number) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4);
    const lum = (c: number[]) => 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2]);
    const rgba = (css: string) => {
      const m = css.startsWith("#") ? [1, 3, 5, 7].map((i) => (css.length > i ? parseInt(css.slice(i, i + 2), 16) : 255)) : css.match(/[\d.]+/g)!.map(Number);
      return css.startsWith("#") ? [m[0], m[1], m[2], m[3] / 255] : [m[0], m[1], m[2], m[3] ?? 1];
    };
    const lay = (top: number[], under: number[]) => [0, 1, 2].map((i) => top[i] * top[3] + under[i] * (1 - top[3]));
    for (const colorScheme of ["light", "dark"] as const) {
      const app = await launch(744, "zh-CN", { colorScheme });
      await app.keyboard.press("mod+2");
      await app.press("id:flow-connections");
      await app.waitFor("id:flow-canvas");
      // Take the first step of the path: a press on a bar of the graph's left side; the bars' places are the graph's own, so look for one.
      const canvas = box(app, "flow-canvas");
      for (let y = 8; y < canvas.height && !app.shows("id:flow-step-0"); y += 12) await app.press("id:flow-canvas", { position: { x: 4, y } });
      expect(app.shows("id:flow-step-0")).toBe(true);
      const label = app.texts().find((t) => t.startsWith("策略 · "))!;
      const chip = app.spanStyle(`id:flow-step-0 >> text:${label}`).color.toLowerCase();
      expect(chip).toBe(seen(value(colorScheme, "foreground")));
      expect(app.texts().filter((t) => t === "✕")).toHaveLength(0);
      const wash = rgba(value(colorScheme, "primary-soft"));
      for (const ground of ["background", "card"] as const) {
        const base = lay(rgba(value(colorScheme, ground)), [0, 0, 0]);
        const under = lay(wash, base);
        const text = lay(rgba(chip), under);
        expect((Math.max(lum(text), lum(under)) + 0.05) / (Math.min(lum(text), lum(under)) + 0.05)).toBeGreaterThanOrEqual(4.5);
        // The cross, the chip's mark, is the accent: 3:1 on the wash.
        const mark = lay(rgba(value(colorScheme, "primary")), under);
        expect((Math.max(lum(mark), lum(under)) + 0.05) / (Math.min(lum(mark), lum(under)) + 0.05)).toBeGreaterThanOrEqual(3);
      }
    }
  });

  test("a connection with no traffic is written in the muted ink, which is 4.5:1, not the faint one", async () => {
    const quiet = { ...ROWS[1], id: "quiet", domain: "quiet.example.org", uploaded: 0, downloaded: 0 };
    for (const colorScheme of ["light", "dark"] as const) {
      const app = await launch(744, "en-US", { colorScheme, modules: modules([ROWS[1], quiet]) });
      await app.keyboard.press("mod+2");
      await app.press("id:flow-connections");
      await app.waitFor("id:flow-row-quiet");
      const hex = (name: string) => {
        const color = value(colorScheme, name as never);
        if (color.startsWith("#")) return (color.length === 7 ? `${color}ff` : color).toLowerCase();
        const [r, g, b, a = 1] = color.match(/[\d.]+/g)!.map(Number);
        return `#${[r, g, b, Math.round(a * 255)].map((v) => v.toString(16).padStart(2, "0")).join("")}`;
      };
      expect(app.spanStyle("id:flow-row-quiet >> text:—").color).toBe(hex("muted-foreground"));
      expect(app.spanStyle("id:flow-row-r1 >> text:392 KB").color).toBe(hex("foreground"));
      expect(app.spanStyle("id:flow-row-quiet >> text:—").color).not.toBe(hex("faint"));
    }
  });

  test("the segmented controls show their choice clearly in both appearances", async () => {
    for (const colorScheme of ["light", "dark"] as const) {
      const app = await launch(744, "en-US", { colorScheme });
      await app.keyboard.press("mod+2");
      await app.press("id:flow-connections");
      await app.waitFor("id:mobile-connections");
      for (const id of ["flow-range", "flow-dim", "flow-metric"]) {
        const track = app.viewStyle(`id:${id}`)?.backgroundColor;
        // A neutral fill that stands off the page and the card in either appearance.
        expect(track).toBe(colorScheme === "light" ? "#7676801f" : "#7676804d");
      }
      const chosen = () => app.spanStyle("text:Session");
      const other = () => app.spanStyle("text:15 min");
      expect(chosen().fontWeight).not.toBe(600);
      await app.press("id:flow-range-session");
      // The chosen label is the strongest ink of the appearance, bold; the others are legible but plainer.
      expect(chosen().fontWeight).toBe(600);
      expect(chosen().color).toBe(colorScheme === "light" ? "#000000ff" : "#ffffffff");
      expect(other().fontWeight).not.toBe(600);
      expect(other().color).not.toBe(chosen().color);
      expect(app.accessibility("id:flow-range-session")?.selected).toBe(true);
      expect(app.accessibility("id:flow-range-15m")?.selected).toBe(false);
    }
  });
});

describe("shape and spacing", () => {
  const PHONE = 375;
  const radii = (app: App, id: string) => app.viewStyle(`id:${id}`)?.cornerRadii;

  test("the tokens nest: a control is the card's corner inset by its padding, a thumb the control's inset by its track", () => {
    expect(SPACE.page).toBe(16);
    expect(SPACE.section).toBeGreaterThan(SPACE.control);
    expect(RADIUS.control).toBe(concentric(RADIUS.card, SPACE.card));
    expect(RADIUS.thumb).toBe(concentric(RADIUS.control, TRACK_PADDING));
    expect(RADIUS.card).toBeGreaterThan(RADIUS.control);
    expect(RADIUS.control).toBeGreaterThan(RADIUS.thumb);
    expect(RADIUS.compact).toBeGreaterThan(RADIUS.cell);
    for (const space of Object.values(SPACE)) expect(space % 4).toBe(0);
  });

  for (const locale of LOCALES)
    test(`${locale}: every page's cards stand ${SPACE.page}pt from both screen edges, with the large card radius`, async () => {
      const app = await launch(PHONE, locale);
      const edge = (id: string) => {
        const b = box(app, id);
        expect(b.x).toBe(SPACE.page);
        expect(b.x + b.width).toBe(PHONE - SPACE.page);
      };
      for (const id of ["live-card", "overview-traffic"]) edge(id);
      expect(radii(app, "live-card")).toEqual(corners(RADIUS.card));
      expect(radii(app, "overview-traffic-card")).toEqual(corners(RADIUS.card));

      await app.keyboard.press("mod+2");
      await app.waitFor("id:flow-week");
      for (const id of ["flow-heat", "flow-totals"]) edge(id);
      expect(radii(app, "flow-heat-card")).toEqual(corners(RADIUS.card));
      expect(radii(app, "flow-totals-card")).toEqual(corners(RADIUS.card));

      await app.keyboard.press("mod+3");
      await app.waitFor("id:settings-logout");
      for (const id of ["settings-account", "settings-service"]) edge(id);
      expect(radii(app, "settings-service-card")).toEqual(corners(RADIUS.card));
      // A row's text starts a card's padding inside the card, and the cards are a section apart.
      expect(box(app, "settings-logout").x).toBe(SPACE.page + SPACE.card);
      expect(box(app, "settings-account").y + box(app, "settings-account").height + SPACE.compact).toBeLessThan(box(app, "settings-service").y);
    });

  test("the live card and the sections below it are one section apart, side by side or stacked", async () => {
    const stacked = await launch(PHONE, "en-US");
    const card = box(stacked, "live-card");
    expect(box(stacked, "overview-traffic").y - (card.y + card.height)).toBe(SPACE.section);
    const wide = await launch(1133, "en-US");
    const live = box(wide, "live-card");
    expect(box(wide, "overview-traffic").x - (live.x + live.width)).toBe(SPACE.section);
  });

  test("the range control sits concentric in the live card: its corner shares the card's center", async () => {
    for (const colorScheme of ["light", "dark"] as const) {
      const app = await launch(PHONE, "en-US", { colorScheme });
      const card = box(app, "live-card");
      const track = box(app, "wave-range");
      // Inset by the card's padding on the left, right and bottom, so card radius less the inset is its own.
      expect(track.x - card.x).toBe(SPACE.card);
      expect(card.x + card.width - (track.x + track.width)).toBe(SPACE.card);
      expect(card.y + card.height - (track.y + track.height)).toBe(SPACE.card);
      expect(radii(app, "wave-range")).toEqual(corners(concentric(RADIUS.card, SPACE.card)));
      // And its thumb sits inside the track by the track's padding, with the corner inset by as much.
      const thumb = box(app, "wave-range-1m");
      expect(thumb.x - track.x).toBe(TRACK_PADDING);
      expect(thumb.y - track.y).toBe(TRACK_PADDING);
      expect(radii(app, "wave-range-1m")).toEqual(corners(concentric(RADIUS.control, TRACK_PADDING)));
    }
  });

  test("the heat card's controls sit a card's padding inside it, with the same concentric corners", async () => {
    const app = await launch(PHONE, "en-US");
    await app.keyboard.press("mod+2");
    await app.waitFor("id:flow-week");
    const track = box(app, "flow-view");
    const week = box(app, "flow-week");
    const heat = box(app, "flow-heat");
    expect(track.x - heat.x).toBe(SPACE.card);
    expect(week.x - heat.x).toBe(SPACE.card);
    expect(heat.x + heat.width - (week.x + week.width)).toBe(SPACE.card);
    expect(radii(app, "flow-view")).toEqual(corners(RADIUS.control));
    expect(radii(app, "flow-cell-0-0")).toEqual(corners(RADIUS.cell));
    await app.press("id:flow-view-month");
    expect(radii(app, "flow-day-10")).toEqual(corners(RADIUS.compact));
  });

  test("the connection page's search field and segmented controls share one corner, its graph card the large one", async () => {
    const app = await launch(PHONE, "en-US");
    await app.keyboard.press("mod+2");
    await app.press("id:flow-connections");
    await app.waitFor("id:mobile-connections");
    for (const id of ["flow-range", "flow-dim", "flow-metric"]) expect(radii(app, id)).toEqual(corners(RADIUS.control));
    expect(box(app, "flow-range").x).toBe(SPACE.page);
    expect(box(app, "flow-graph").x).toBe(SPACE.page);
    expect(radii(app, "flow-graph")).toEqual(corners(RADIUS.card));
    expect(radii(app, "flow-table-card")).toEqual(corners(RADIUS.card));
  });

  test("the sign-in page: fields on wells, capsule buttons, the margin of every other page", async () => {
    const app = await open("./App.tsx", { platform: "ios", width: PHONE, height: 812, locale: "en-US", modules: signedOut() });
    await app.waitFor("id:login-submit");
    const submit = box(app, "login-submit");
    expect(submit.x).toBe(SPACE.page);
    expect(submit.x + submit.width).toBe(PHONE - SPACE.page);
    // A capsule: every corner reaches half the button's height (what is more is the shape's to round off).
    const scan = box(app, "login-scan");
    for (const [id, height] of [["login-submit", submit.height], ["login-scan", scan.height]] as const) {
      const corner = radii(app, id);
      expect(corner).toHaveLength(4);
      for (const radius of corner!) expect(radius).toBeGreaterThanOrEqual(height / 2);
    }
    // Each field is a well the width of the page's column (its 1 point edge inside the margin), a finger high on iOS; the scan
    // button keeps a small margin to its edge.
    for (const id of ["login-email", "login-password"]) {
      const field = box(app, id);
      expect(field.x).toBe(SPACE.page + 1);
      expect(field.width).toBe(submit.width - 2);
      expect(field.height).toBeGreaterThanOrEqual(44);
    }
    expect(box(app, "login-server").x).toBe(SPACE.page + 1);
    expect(SPACE.page + submit.width - 1 - (scan.x + scan.width)).toBeGreaterThanOrEqual(SPACE.compact);
    expect(box(app, "language-picker").x).toBe(SPACE.page);
  });

  test("the language choices are control-radius cells on a wide window and one large card of rows on a narrow one", async () => {
    const wide = await open("./App.tsx", { platform: "ios", width: 744, height: 1133, locale: "en-US", modules: signedOut() });
    await wide.waitFor("id:language-picker-en");
    for (const id of ["system", "zh", "en"]) expect(radii(wide, `language-picker-${id}`)).toEqual(corners(RADIUS.control));
    const narrow = await open("./App.tsx", { platform: "ios", width: 320, height: 568, locale: "en-US", modules: signedOut() });
    await narrow.waitFor("id:language-picker-en");
    expect(box(narrow, "language-picker").x).toBe(SPACE.page);
    expect(box(narrow, "language-picker-system").x).toBe(SPACE.page);
  });

  test("a notice is a large card of its own, a page margin from the screen's edges", async () => {
    const app = await open("./App.tsx", { platform: "ios", width: PHONE, height: 812, locale: "en-US", modules: signedOut("No route to the service.") });
    await app.waitFor("id:login-error");
    const notice = box(app, "login-error");
    expect(notice.x).toBe(SPACE.page);
    expect(notice.x + notice.width).toBe(PHONE - SPACE.page);
    expect(radii(app, "login-error")).toEqual(corners(RADIUS.card));
  });
});

// The pinned-key line of the login and the change-service pages (`src/mobile/ServiceFields.tsx`), on both phones.
// The fingerprint it carries is what a person checks against their provider's, so it is never cut short: it wraps
// between its four-character groups, and under large text the toggle goes below it. `KEY`'s fingerprint is below.
describe("pinned key line", () => {
  const FINGERPRINT = "630D CD29 66C4 3366";
  const SAID = { "en-US": `Key pinned ${FINGERPRINT}`, "zh-CN": `已固定公钥 ${FINGERPRINT}` } as const;
  // The least lines each case needs: the text is about 30 monospaced characters (a Chinese label counts double).
  const CASES: { locale: keyof typeof SAID; width: number; fontScale: number; lines: number }[] = [
    { locale: "en-US", width: 412, fontScale: 1, lines: 1 },
    { locale: "en-US", width: 412, fontScale: 1.5, lines: 1 },
    { locale: "en-US", width: 320, fontScale: 1.5, lines: 2 },
    { locale: "en-US", width: 320, fontScale: 1.75, lines: 2 },
    { locale: "zh-CN", width: 412, fontScale: 1.5, lines: 1 },
    { locale: "zh-CN", width: 320, fontScale: 1.75, lines: 2 },
  ];
  const LINE = (FONT_SIZE.footnote * 5) / 4;

  /** `lay`'s checks, a failure of which names the case. */
  async function check(app: App, prefix: "login" | "service", c: (typeof CASES)[number]) {
    try {
      await lay(app, prefix, c);
    } catch (e) {
      throw new Error(`${prefix} ${c.locale} ${c.width}pt x${c.fontScale}: ${(e as Error).message}`);
    }
  }

  async function lay(app: App, prefix: "login" | "service", c: (typeof CASES)[number]) {
    await app.waitFor(`id:${prefix}-key-toggle`);
    expect(app.accessibility(`id:${prefix}-key-toggle`)?.label).toBe(c.locale === "zh-CN" ? "添加公钥" : "Add public key");
    await app.press(`id:${prefix}-key-toggle`);
    await app.waitFor(`id:${prefix}-key`);
    expect(app.accessibility(`id:${prefix}-key-toggle`)?.label).toBe(c.locale === "zh-CN" ? "移除公钥" : "Remove public key");
    await app.type(`id:${prefix}-key`, KEY);
    await app.waitUntil(() => app.accessibility(`id:${prefix}-pinned`)?.name === SAID[c.locale]);
    const pinned = box(app, `${prefix}-pinned`);
    const toggle = box(app, `${prefix}-key-toggle`);
    // Whole: the box has every line the text needs, and what it has is a whole number of lines.
    const lines = pinned.height / (LINE * c.fontScale);
    expect(Math.round(lines)).toBeGreaterThanOrEqual(c.lines);
    expect(Math.abs(lines - Math.round(lines))).toBeLessThan(0.2);
    // Inside the window, with the action still there and as tall as a finger needs.
    expect(pinned.x).toBeGreaterThanOrEqual(0);
    expect(pinned.x + pinned.width).toBeLessThanOrEqual(c.width + 0.5);
    expect(toggle.x + toggle.width).toBeLessThanOrEqual(c.width + 0.5);
    expect(toggle.height).toBeGreaterThanOrEqual(32);
    // Large text stacks the toggle under the line; ordinary text keeps it beside.
    if (c.fontScale > 1.3) expect(toggle.y).toBeGreaterThanOrEqual(pinned.y + pinned.height - 0.5);
    else expect(toggle.x).toBeGreaterThanOrEqual(pinned.x + pinned.width - 0.5);
    // The action still works: it takes the key field and the line away.
    await app.press(`id:${prefix}-key-toggle`);
    expect(app.shows(`id:${prefix}-key`)).toBe(false);
    expect(app.accessibility(`id:${prefix}-pinned`)?.name ?? "").toBe("");
  }

  for (const platform of ["ios", "android"] as const)
    test(`${platform}: sign-in shows the whole fingerprint at every width and text size`, async () => {
      for (const c of CASES) {
        const app = await open("./App.tsx", { platform, width: c.width, height: 915, locale: c.locale, fontScale: c.fontScale, modules: signedOut() });
        await check(app, "login", c);
      }
    });

  for (const platform of ["ios", "android"] as const)
    test(`${platform}: changing the service shows the whole fingerprint at every width and text size`, async () => {
      for (const c of CASES) {
        const app = await open("./App.tsx", { platform, width: c.width, height: 915, locale: c.locale, fontScale: c.fontScale, modules: modules() });
        await app.waitFor("id:connect-toggle");
        await app.keyboard.press("mod+3");
        await app.waitFor("id:service-change");
        await app.press("id:service-change");
        await app.waitFor("id:mobile-service");
        await check(app, "service", c);
      }
    });
});
