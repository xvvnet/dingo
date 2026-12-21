// `nsh test` for the menu bar item: rate and calendar maths, the menu bar title, and the panel
// (opened through `TrayHarness.tsx`, which composes `setupTray` and `<TrayPanel/>` as App.tsx does).
// `Dingo.request` is replaced by a stand-in that speaks typed snapshot props; nothing touches the network or the VPN.
// Text comes from locales/tray.yml: the Chinese checks name `zh-CN` (pure functions take it as their last argument,
// the app is opened in it), the English ones `en`, and one test switches the language of an open app.

import { beforeEach, describe, expect, open, test } from "nsh/test";
import { formatBytes, formatDuration, formatRate, monthDay, monthName, shortRate, stateText, weekdayCompact, weekdays, weekdayShort } from "./src/format";
import { activeTcp, flows, hourly, measuredRates, monthGrid, partial, rates, record, resetTelemetry, series, totals, weekGrid } from "./src/telemetry";
import { gridMove, placePanel } from "./src/tray";
import { value } from "./src/ui/palette";
import type { Scheme, TokenName } from "./src/ui/palette";
import { calendarSize, placeCalendar } from "./src/desktop";
import { buildTrayMenu, trayAction, trayBars, trayTitle, trayTooltip } from "./src/trayMenu";

const MB = 1048576;

const base = {
  configured: true,
  account: "me@example.com",
  state: "connected",
  uploaded: 0,
  downloaded: 0,
  connectedAt: 1,
  revision: 1,
  reporting: false,
  diagnostics: false,
  error: null,
} as const;

describe("rate text", () => {
  test("formatRate keeps three significant digits", () => {
    expect(formatRate(0)).toBe("0 B/s");
    expect(formatRate(1536)).toBe("1.5 KB/s");
    expect(formatRate(1.5 * MB)).toBe("1.50 MB/s");
    expect(formatRate(-5)).toBe("0 B/s");
    expect(formatRate(Number.NaN)).toBe("0 B/s");
  });

  test("shortRate never exceeds four characters", () => {
    expect(shortRate(0)).toBe("0B");
    expect(shortRate(999)).toBe("999B");
    expect(shortRate(1000)).toBe("1K");
    expect(shortRate(12 * 1024 + 100)).toBe("12K");
    expect(shortRate(1023000)).toBe("999K");
    expect(shortRate(1.2 * MB)).toBe("1.2M");
    expect(shortRate(340 * MB)).toBe("340M");
    expect(shortRate(1.2 * 1024 * MB)).toBe("1.2G");
    for (const v of [1, 99, 1000, 5000, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e12]) expect(shortRate(v).length).toBeLessThanOrEqual(4);
  });
});

describe("menu bar item", () => {
  test("the rates sit beside the icon only while connected", () => {
    const r = { up: 2048, down: 3 * MB };
    const runs = trayTitle(base, r);
    expect(runs).toHaveLength(1);
    expect(runs[0].text).toContain("↑");
    expect(runs[0].text).toContain("2K");
    expect(runs[0].text).toContain("3.0M");
    expect(trayTitle({ ...base, state: "disconnected" }, r)).toEqual([]);
    expect(trayTitle({ ...base, state: "connecting" }, r)).toEqual([]);
    expect(trayTitle({ ...base, account: null }, r)).toEqual([]);
  });

  test("columns keep their width as the numbers change", () => {
    const width = (up: number, down: number) => trayTitle(base, { up, down })[0].text.length;
    expect(width(0, 0)).toBe(width(999 * 1024, 340 * MB));
  });

  test("the tooltip names the rates while connected, and only then", () => {
    expect(trayTooltip(base, { up: 1024, down: MB }, "zh-CN")).toBe("Dingo · 已连接 · ↓ 1.00 MB/s  ↑ 1.0 KB/s");
    expect(trayTooltip(base, undefined, "zh-CN")).toBe("Dingo · 已连接");
    expect(trayTooltip({ ...base, state: "disconnected" }, { up: 1, down: 1 }, "zh-CN")).toBe("Dingo · 未连接");
    expect(trayTooltip({ ...base, configured: false, account: null }, undefined, "zh-CN")).toBe("Dingo · 尚未配置服务");
  });

  test("the tooltip, the states and the action read in English", () => {
    expect(trayTooltip(base, { up: 1024, down: MB }, "en")).toBe("Dingo · Connected · ↓ 1.00 MB/s  ↑ 1.0 KB/s");
    expect(trayTooltip(base, undefined, "en")).toBe("Dingo · Connected");
    expect(trayTooltip({ ...base, state: "disconnected" }, { up: 1, down: 1 }, "en")).toBe("Dingo · Disconnected");
    expect(trayTooltip({ ...base, configured: false, account: null }, undefined, "en")).toBe("Dingo · Service not configured");
    expect(stateText("connecting", "en")).toBe("Connecting…");
    expect(stateText("error", "en")).toBe("Connection error");
    expect(stateText("error", "zh-CN")).toBe("连接出错");
    const act = (s: Parameters<typeof trayAction>[0], locale: string) => trayAction(s, false, locale).label;
    expect(act(base, "zh-CN")).toBe("断开连接");
    expect(act(base, "en")).toBe("Disconnect");
    expect(act({ ...base, state: "connecting" }, "zh-CN")).toBe("取消连接");
    expect(act({ ...base, state: "connecting" }, "en")).toBe("Cancel Connecting");
    expect(act({ ...base, state: "disconnecting" }, "en")).toBe("Disconnecting…");
    expect(act({ ...base, state: "disconnected" }, "en")).toBe("Connect");
    expect(act({ ...base, account: null }, "zh-CN")).toBe("登录…");
    expect(act({ ...base, account: null }, "en")).toBe("Sign In…");
  });

  test("durations, weekdays and months follow the language", () => {
    const day = 86_400_000;
    expect(formatDuration(2 * day + 3_723_000, "zh-CN")).toBe("2天 01:02:03");
    expect(formatDuration(2 * day + 3_723_000, "en")).toBe("2d 01:02:03");
    expect(formatDuration(65_000, "en")).toBe("01:05");
    expect(weekdays("zh-CN")).toEqual(["一", "二", "三", "四", "五", "六", "日"]);
    expect(weekdays("en")).toEqual(["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"]);
    expect(weekdayCompact(6, "en")).toBe("Su");
    expect(weekdayShort(0, "zh-CN")).toBe("周一");
    expect(weekdayShort(0, "en")).toBe("Mon");
    expect(monthName(3, "zh-CN")).toBe("3 月");
    expect(monthName(3, "en")).toBe("March");
    expect(monthDay(3, 18, "zh-CN")).toBe("3 月 18 日");
    expect(monthDay(3, 18, "en")).toBe("Mar 18");
    // Past the ends: nothing is made up.
    expect(weekdayCompact(9, "en")).toBe("");
  });

  test("the panel opens under the icon and stays on the screen", () => {
    const screen = {
      bounds: { origin: { x: 0, y: 0 }, size: { width: 1440, height: 900 } },
      visibleBounds: { origin: { x: 0, y: 24 }, size: { width: 1440, height: 850 } },
      primary: true,
    };
    const icon = (x: number) => ({ origin: { x, y: 0 }, size: { width: 80, height: 24 } });
    expect(placePanel(icon(900), [screen])).toEqual({ x: 778, y: 28 });
    expect(placePanel(icon(1380), [screen])).toEqual({ x: 1108, y: 28 });
    expect(placePanel(icon(0), [screen]).x).toBe(8);
    expect(placePanel(null, [screen])).toEqual({ x: 1108, y: 28 });
  });
});

describe("desktop month", () => {
  const screen = {
    bounds: { origin: { x: 0, y: 0 }, size: { width: 1440, height: 900 } },
    visibleBounds: { origin: { x: 0, y: 24 }, size: { width: 1440, height: 800 } },
    primary: true,
  };
  const actions = { busy: false, showWindow: () => {}, openSettings: () => {}, toggle: () => {} };
  const labels = (s: Parameters<typeof buildTrayMenu>[0], extra = {}, locale = "zh-CN") =>
    buildTrayMenu(s, { ...actions, ...extra }, locale).map((i) => ("label" in i ? i.label : null));

  test("it is sized by the rows of the month and sits low on the right, clear of the Dock", () => {
    // 1 March 2026 is a Sunday: six blanks and 31 days make six rows.
    expect(calendarSize(37).height).toBeGreaterThan(calendarSize(35).height);
    expect(calendarSize(28).height).toBe(calendarSize(1).height);
    const size = calendarSize(35);
    const at = placeCalendar(size, [screen]);
    expect(at.x + size.width).toBe(1440 - 20);
    expect(at.y + size.height).toBe(24 + 800 - 20);
  });

  test("the menu offers to show it, then to hide it, only when signed in", () => {
    const off = { desktopCalendar: { shown: false, toggle: () => {} } };
    const on = { desktopCalendar: { shown: true, toggle: () => {} } };
    expect(labels(base, off)).toContain("显示桌面月历");
    expect(labels(base, on)).toContain("隐藏桌面月历");
    expect(labels({ ...base, account: null }, off)).not.toContain("显示桌面月历");
    expect(labels({ ...base, configured: false, account: null }, off)).not.toContain("显示桌面月历");
    expect(labels(base)).not.toContain("显示桌面月历");
  });

  test("the menu reads in each language, with the same items", () => {
    const off = { desktopCalendar: { shown: false, toggle: () => {} } };
    const on = { desktopCalendar: { shown: true, toggle: () => {} } };
    expect(labels(base, off, "zh-CN")).toEqual(["Dingo · 已连接", "↑ 0 B   ↓ 0 B", null, "断开连接", null, "显示 Dingo", "显示桌面月历", "设置…", null, "退出 Dingo"]);
    expect(labels(base, off, "en")).toEqual(["Dingo · Connected", "↑ 0 B   ↓ 0 B", null, "Disconnect", null, "Show Dingo", "Show Desktop Calendar", "Settings…", null, "Quit Dingo"]);
    expect(labels(base, on, "en")).toContain("Hide Desktop Calendar");
    expect(labels({ ...base, configured: false, account: null, state: "disconnected" }, off, "en")[0]).toBe("Dingo · Service not configured");
    expect(labels({ ...base, account: null, state: "disconnected" }, off, "en")).toContain("Sign In…");
    expect(labels({ ...base, account: null, state: "disconnected" }, off, "en")).not.toContain("Show Desktop Calendar");
    // A custom error text is shown as it is, in either language.
    expect(labels({ ...base, error: "握手超时" }, off, "en")).toContain("⚠ 握手超时");
    expect(labels({ ...base, error: "握手超时" }, off, "zh-CN")).toContain("⚠ 握手超时");
  });
});

describe("rates from counters", () => {
  const T0 = Date.UTC(2026, 2, 18, 10, 0, 0);
  beforeEach(() => resetTelemetry());

  const sample = (uploaded: number, downloaded: number, extra: Partial<Parameters<typeof record>[0]> = {}) => ({
    account: "me@example.com",
    state: "connected",
    uploaded,
    downloaded,
    ...extra,
  });

  test("the first poll only sets the baseline", () => {
    record(sample(500, 900), T0);
    expect(series()).toEqual([]);
    expect(rates(T0)).toEqual({ up: 0, down: 0, peak: 0 });
  });

  test("the waveform and tray get each sample before the overview finishes its transition", () => {
    record(sample(0, 0), T0);
    record(sample(2000, 10000), T0 + 2000);
    expect(series()).toEqual([{ at: T0 + 2000, up: 1000, down: 5000 }]);
    expect(rates(T0 + 2000)).toEqual({ up: 0, down: 0, peak: 5000 });
    record(sample(2000, 12000), T0 + 4000);
    expect(series().map((p) => p.down)).toEqual([5000, 1000]);
    expect(measuredRates().down).toBe(1000);
    expect(rates(T0 + 4000).down).toBe(5000);
    expect(rates(T0 + 4150).down).toBe(1000);
    expect(rates(T0 + 6000).peak).toBe(5000);
  });

  test("a counter that went down is a new session whose bytes all count", () => {
    record(sample(5000, 9000), T0);
    record(sample(100, 200), T0 + 2000);
    expect(series()[0]).toEqual({ at: T0 + 2000, up: 50, down: 100 });
  });

  test("nothing counts while the tunnel is down", () => {
    record(sample(0, 0, { state: "disconnected" }), T0);
    record(sample(9000, 9000, { state: "disconnected" }), T0 + 2000);
    expect(series()[0].down).toBe(0);
    expect(rates(T0 + 2000).down).toBe(0);
    expect(hourly()).toEqual([]);
  });

  test("a poll that follows another within a quarter second waits for the next one", () => {
    record(sample(0, 0), T0);
    record(sample(100, 100), T0 + 100);
    expect(series()).toEqual([]);
    record(sample(2000, 2000), T0 + 2000);
    expect(series()[0].down).toBe(1000);
  });

  test("the tray keeps a minute of peaks with four samples per bar", () => {
    const points = Array.from({ length: 121 }, (_, i) => ({ at: T0 + i * 500, up: 0, down: i }));
    points[0].down = 1000;
    points[118].down = 500;
    const bars = trayBars(points, T0 + 60000);
    expect(bars).toHaveLength(30);
    expect(bars[0]).toBe(4);
    expect(bars[29]).toBe(500);
  });

  test("the series keeps half an hour", () => {
    record(sample(0, 0), T0);
    for (let i = 1; i <= 1000; i += 1) record(sample(i * 1000, i * 1000), T0 + i * 2000);
    const points = series();
    expect(points.length).toBeLessThanOrEqual(901);
    expect(points[points.length - 1].at - points[0].at).toBeLessThanOrEqual(30 * 60 * 1000);
  });

  test("hours come from the counters until native sends its own", () => {
    record(sample(0, 0), T0);
    record(sample(1000, 4000), T0 + 2000);
    expect(hourly()).toEqual([{ at: T0, uploaded: 1000, downloaded: 4000 }]);
    const native = [{ at: T0 - 3600000, uploaded: 7, downloaded: 9 }, { at: T0, uploaded: 2000, downloaded: 8000 }];
    record(sample(1000, 4000, { hours: native }), T0 + 4000);
    expect(hourly()).toEqual(native);
  });

  test("hours older than 35 days are dropped", () => {
    const old = { at: T0 - 36 * 24 * 3600000, uploaded: 1, downloaded: 1 };
    const fresh = { at: T0 - 24 * 3600000, uploaded: 2, downloaded: 2 };
    record(sample(0, 0, { hours: [old, fresh] }), T0);
    expect(hourly()).toEqual([fresh]);
  });

  test("connections, the open count and the partial flag follow native", () => {
    const row = { id: "a", startedAt: 1, endedAt: 0, domain: "example.com", rule: "MATCH 默认", policy: "默认", outbound: "直连", uploaded: 1, downloaded: 2, count: 1 };
    record(sample(0, 0, { flows: [row], activeTcp: 7, partial: true }), T0);
    expect(flows()).toEqual([row]);
    expect(activeTcp()).toBe(7);
    expect(partial()).toBe(true);
    record(sample(0, 0), T0 + 2000);
    expect(flows()).toEqual([]);
    expect(activeTcp()).toBe(0);
    expect(partial()).toBe(false);
  });

  test("another account starts from nothing", () => {
    record(sample(0, 0), T0);
    record(sample(1000, 1000, { flows: [{ id: "x", startedAt: 1, endedAt: 0, domain: "a", rule: "", policy: "", outbound: "", uploaded: 0, downloaded: 0, count: 1 }] }), T0 + 2000);
    expect(hourly()).toHaveLength(1);
    record({ ...sample(0, 0), account: "other@example.com" }, T0 + 4000);
    expect(series()).toEqual([]);
    expect(hourly()).toEqual([]);
    expect(flows()).toEqual([]);
    expect(rates(T0 + 4000)).toEqual({ up: 0, down: 0, peak: 0 });
    // Signing out clears it too.
    record(sample(0, 0), T0 + 6000);
    record(sample(500, 500), T0 + 8000);
    record({ ...sample(0, 0), account: null, state: "disconnected" }, T0 + 10000);
    expect(hourly()).toEqual([]);
  });
});

describe("calendar", () => {
  // Wednesday 18 March 2026, 15:30 local.
  const NOW = new Date(2026, 2, 18, 15, 30).getTime();
  const at = (day: number, hour: number) => new Date(2026, 2, day, hour).getTime();
  const hours = [
    { at: at(16, 9), uploaded: MB, downloaded: 3 * MB },
    { at: at(18, 14), uploaded: 2 * MB, downloaded: 6 * MB },
    { at: at(18, 15), uploaded: 0, downloaded: MB },
    { at: at(3, 20), uploaded: MB, downloaded: MB },
    { at: new Date(2026, 1, 27, 10).getTime(), uploaded: 5 * MB, downloaded: 5 * MB },
  ];

  test("the week is Monday first, with hours to come left empty", () => {
    const grid = weekGrid(hours, NOW);
    expect(grid.rows).toHaveLength(7);
    expect(grid.rows[0]).toHaveLength(24);
    expect(grid.rows[0][9].bytes).toBe(4 * MB);
    expect(grid.rows[2][14].bytes).toBe(8 * MB);
    expect(grid.rows[2][13].bytes).toBe(0);
    expect(grid.rows[2][15].now).toBe(true);
    expect(grid.rows[2][15].bytes).toBe(MB);
    expect(grid.rows[2][16].bytes).toBeNull();
    expect(grid.rows[3][0].bytes).toBeNull();
    expect(grid.max).toBe(8 * MB);
    expect(grid.peak).toEqual({ day: 2, hour: 14, bytes: 8 * MB });
    // Earlier weeks are not in it.
    expect(grid.rows.flat().reduce((sum, c) => sum + (c.bytes ?? 0), 0)).toBe(13 * MB);
  });

  test("an empty week has no peak", () => {
    const grid = weekGrid([], NOW);
    expect(grid.peak).toBeNull();
    expect(grid.max).toBe(0);
  });

  test("the month starts under its weekday and counts days with traffic", () => {
    const grid = monthGrid(hours, NOW);
    expect(grid.month).toBe(3);
    // 1 March 2026 is a Sunday: six blanks come first.
    expect(grid.cells.slice(0, 6).every((c) => c.day === 0)).toBe(true);
    expect(grid.cells).toHaveLength(6 + 31);
    const day = (n: number) => grid.cells[5 + n];
    expect(day(18).now).toBe(true);
    expect(day(18).bytes).toBe(9 * MB);
    expect(day(3).bytes).toBe(2 * MB);
    expect(day(19).bytes).toBeNull();
    expect(grid.activeDays).toBe(3);
    expect(grid.total).toBe(15 * MB);
    expect(grid.max).toBe(9 * MB);
  });

  test("today and this month are cut in local time", () => {
    expect(totals(hours, NOW)).toEqual({ today: 9 * MB, month: 15 * MB });
    expect(totals([], NOW)).toEqual({ today: 0, month: 0 });
  });
});

// ── The panel ──────────────────────────────────────────────────────────────────

const WINDOW = { platform: "macos", width: 410, height: 540 } as const;
const PANEL = "id:tray-panel";

interface Wire {
  configured: boolean;
  account: string | null;
  state: string;
  uploaded: number;
  downloaded: number;
  connectedAt: number | null;
  revision: number;
  reporting: boolean;
  diagnostics: boolean;
  error: string | null;
  activeTcp?: number;
  hours?: unknown[];
  flows?: unknown[];
  partial?: boolean;
}

/** Native's stand-in: each status poll moves the counters by `step` while connected. */
function native(initial: Partial<Wire> = {}, step = { up: 2000, down: 10000 }) {
  const wire: Wire = {
    configured: true,
    account: "me@example.com",
    state: "connected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: Date.now(),
    revision: 1,
    reporting: false,
    diagnostics: false,
    error: null,
    ...initial,
  };
  const log: string[] = [];
  const request = (req: { action: string }) => {
    log.push(req.action);
    switch (req.action) {
      case "status":
        if (wire.state === "connected") {
          wire.uploaded += step.up;
          wire.downloaded += step.down;
        }
        break;
      case "connect":
        wire.state = "connected";
        wire.connectedAt = Date.now();
        break;
      case "disconnect":
        wire.state = "disconnected";
        wire.connectedAt = null;
        break;
    }
    return { kind: "snapshot", snapshot: wire };
  };
  return { wire, log, modules: { "dingo-native": { "Dingo.request": request } } };
}

async function opened(initial: Partial<Wire> = {}, storage: Record<string, string> = {}, locale = "zh-CN", fixedTime?: number) {
  const n = native(initial);
  const app = await open("./TrayHarness.tsx", {
    ...WINDOW,
    locale,
    modules: n.modules,
    clock: fixedTime === undefined ? {} : { time: fixedTime },
    storage,
  });
  // A fixed moment is held still: steps do not move the clock while native's answer is on its way.
  if (fixedTime !== undefined) app.clock!.pause();
  await app.waitFor("id:icon");
  return { app, n };
}

describe("panel", () => {
  test("it is closed until the icon is clicked, and a second click closes it", async () => {
    const { app } = await opened();
    expect(app.windowIds()).not.toContain("tray-panel");
    await app.press("id:icon");
    await app.waitFor(PANEL);
    expect(app.windowIds()).toContain("tray-panel");
    const bounds = app.window("tray-panel").state()?.bounds;
    expect(bounds?.size.width).toBe(324);
    expect(bounds?.size.height).toBe(478);
    await app.press("id:icon");
    await app.wait(50);
    expect(app.shows(PANEL)).toBe(false);
  });

  test("it shows the rate and the totals of the connected tunnel", async () => {
    // Local noon fixes the hour and the day of the totals, whatever the machine's clock reads.
    const T0 = new Date(2026, 2, 18, 12, 0, 0).getTime();
    const hour = Math.floor(T0 / 3600000) * 3600000;
    const { app } = await opened(
      { connectedAt: T0, hours: [{ at: hour, uploaded: 1024, downloaded: 3 * MB }] },
      {},
      "zh-CN",
      T0,
    );
    await app.press("id:icon");
    await app.waitFor("id:tray-down");
    // The first poll set the baseline at T0; each of the next four moves the counters by 2000 up and 10000 down.
    // With the clock held between ticks, every poll lands on its exact 2-second mark and its answer is rendered
    // before the next one: the sample is always T0 + 8000, never an arbitrary frame of a running clock.
    const sessionBytes = (polls: number) => formatBytes(12000 * polls);
    await app.waitUntil(() => app.texts().includes(sessionBytes(1)));
    for (let polls = 2; polls <= 5; polls += 1) {
      await app.clock!.runFor(2000);
      await app.waitUntil(() => app.texts().includes(sessionBytes(polls)));
    }
    const texts = app.texts();
    expect(texts.some((t) => t.startsWith("已连接"))).toBe(true);
    const displayedDown = texts.find((t) => t.endsWith(" KB/s"));
    const displayedDownValue = Number.parseFloat(displayedDown ?? "0");
    expect(displayedDownValue).toBeGreaterThan(4.4);
    expect(displayedDownValue).toBeLessThan(5.2);
    const displayedUp = texts.find((t) => t.startsWith("↑ ")) ?? "";
    const displayedUpValue = Number.parseFloat(displayedUp.replace("↑ ", ""));
    expect(displayedUp).toMatch(/^↑ \d+ B\/s$/);
    expect(displayedUpValue).toBeGreaterThan(900);
    expect(displayedUpValue).toBeLessThan(1100);
    // Native's hour of 1 KB up and 3 MB down is today's and this month's total.
    expect(texts.filter((t) => t === "3.00 MB")).toHaveLength(2);
  });

  test("the switch connects and disconnects", async () => {
    const { app, n } = await opened({ state: "disconnected", connectedAt: null });
    await app.press("id:icon");
    await app.waitFor("id:tray-toggle");
    await app.press("id:tray-toggle");
    await app.wait(100);
    expect(n.log).toContain("connect");
    await app.press("id:tray-toggle");
    await app.wait(100);
    expect(n.log).toContain("disconnect");
  });

  test("week and month views switch, and a cell can be picked", async () => {
    const { app } = await opened();
    await app.press("id:icon");
    await app.waitFor("id:tray-view-month");
    expect(app.shows("id:tray-cell-0-0")).toBe(true);
    await app.press("id:tray-view-month");
    expect(app.shows("id:tray-cell-0-0")).toBe(false);
    expect(app.shows("id:tray-day-10")).toBe(true);
    await app.press("id:tray-view-week");
    await app.press("id:tray-cell-0-0");
    expect(app.texts().some((t) => t.startsWith("周一 0:00"))).toBe(true);
  });

  test("open and settings reach the app and close the panel", async () => {
    const { app } = await opened();
    await app.press("id:icon");
    await app.waitFor("id:tray-open");
    await app.press("id:tray-settings");
    await app.wait(50);
    expect(app.texts()).toContain("settings");
    expect(app.shows(PANEL)).toBe(false);
    // A click right after the panel closed is the one that closed it; wait it out.
    await app.wait(500);
    await app.press("id:icon");
    await app.waitFor("id:tray-open");
    await app.press("id:tray-open");
    await app.wait(50);
    expect(app.texts()).toContain("settings,window");
  });

  test("signed out it offers sign-in and no totals; unconfigured it offers neither", async () => {
    const out = await opened({ account: null, state: "disconnected", connectedAt: null });
    await out.app.press("id:icon");
    await out.app.waitFor("id:tray-login");
    expect(out.app.shows("id:tray-today")).toBe(false);
    expect(out.app.shows("id:tray-toggle")).toBe(false);
    expect(out.app.window("tray-panel").state()?.bounds.size.height).toBe(218);
    await out.app.press("id:tray-login");
    await out.app.wait(50);
    expect(out.app.texts()).toContain("window");

    const none = await opened({ configured: false, account: null, state: "disconnected", connectedAt: null });
    await none.app.press("id:icon");
    await none.app.waitFor("id:tray-open");
    expect(none.app.shows("id:tray-login")).toBe(false);
    expect(none.app.texts()).toContain("尚未配置服务");
    expect(none.app.window("tray-panel").state()?.bounds.size.height).toBe(172);
  });
});

describe("panel in English", () => {
  test("every line reads in English, and a picked cell names its weekday", async () => {
    const { app } = await opened({ hours: [{ at: Math.floor(Date.now() / 3600000) * 3600000, uploaded: 1024, downloaded: 3 * MB }] }, {}, "en");
    await app.wait(6000);
    await app.press("id:icon");
    await app.waitFor("id:tray-down");
    const texts = app.texts();
    expect(texts.some((t) => t.startsWith("Connected"))).toBe(true);
    expect(texts).toContain("This week");
    expect(texts).toContain("By hour");
    expect(texts).toContain("Month");
    expect(texts).toContain("Session");
    expect(texts).toContain("Today");
    expect(texts).toContain("Open Dingo");
    expect(texts).toContain("Settings…");
    expect(texts).toContain("Quit Dingo");
    expect(texts).toContain("Mo");
    expect(texts.some((t) => /[一-龥]/.test(t))).toBe(false);
    expect(app.accessibility("id:tray-toggle")?.label).toBe("Connect");
    expect(app.accessibility("id:tray-bars")?.label).toBe("Download rate, last minute");
    await app.press("id:tray-cell-0-0");
    expect(app.texts().some((t) => t.startsWith("Mon 0:00"))).toBe(true);
    expect(app.accessibility("id:tray-cell-0-0")?.label).toMatch(/^Mon 0:00, /);
    await app.press("id:tray-view-month");
    expect(app.texts().some((t) => /^(January|February|March|April|May|June|July|August|September|October|November|December)$/.test(t))).toBe(true);
    await app.press("id:tray-day-10");
    expect(app.texts().some((t) => /^[A-Z][a-z]{2} \d+ · /.test(t))).toBe(true);
  });

  test("signed out and unconfigured read in English", async () => {
    const out = await opened({ account: null, state: "disconnected", connectedAt: null }, {}, "en");
    await out.app.press("id:icon");
    await out.app.waitFor("id:tray-login");
    expect(out.app.texts()).toContain("Sign In");
    expect(out.app.texts().some((t) => t.startsWith("Signed out"))).toBe(true);
    expect(out.app.accessibility("id:tray-login")?.label).toBe("Sign In");

    const none = await opened({ configured: false, account: null, state: "disconnected", connectedAt: null }, {}, "en");
    await none.app.press("id:icon");
    await none.app.waitFor("id:tray-open");
    expect(none.app.texts()).toContain("Service not configured");
  });

  test("the language of an open panel changes with the system's, and back", async () => {
    const { app } = await opened({}, {}, "zh-CN");
    await app.press("id:icon");
    await app.waitFor("id:tray-open");
    expect(app.texts()).toContain("打开 Dingo");
    expect(app.texts()).toContain("本周");
    await app.setLocaleSettings({ languages: ["en"] });
    await app.wait(50);
    expect(app.texts()).toContain("Open Dingo");
    expect(app.texts()).toContain("This week");
    expect(app.texts()).not.toContain("打开 Dingo");
    expect(app.accessibility("id:tray-open")?.label).toBe("Open Dingo");
    await app.setLocaleSettings({ languages: ["zh-CN"] });
    await app.wait(50);
    expect(app.texts()).toContain("打开 Dingo");
    expect(app.texts()).toContain("本周");
  });
});

describe("desktop month window", () => {
  test("it is hidden until chosen", async () => {
    const { app } = await opened();
    await app.wait(50);
    expect(app.windowIds()).not.toContain("desktop-calendar");
  });

  test("a click on it opens the panel at the month", async () => {
    const { app } = await opened({}, { desktopCalendar: "1" });
    await app.waitFor("id:desktop-calendar");
    expect(app.windowIds()).toContain("desktop-calendar");
    expect(app.windowIds()).not.toContain("tray-panel");
    // March has no more than six rows: every day of the month has its cell.
    expect(app.shows("id:desktop-day-10")).toBe(true);
    await app.press("id:desktop-calendar");
    await app.waitFor("id:tray-day-10");
    expect(app.shows("id:tray-cell-0-0")).toBe(false);
  });

  test("it reads in English: the month, the weekdays and the summary", async () => {
    // Disconnected, so no counters turn into traffic of the month.
    const { app } = await opened({ state: "disconnected", connectedAt: null }, { desktopCalendar: "1" }, "en");
    await app.waitFor("id:desktop-calendar");
    const texts = app.texts();
    expect(texts.some((t) => /^(January|February|March|April|May|June|July|August|September|October|November|December)$/.test(t))).toBe(true);
    expect(texts).toContain("Mo");
    expect(texts).toContain("No traffic");
    expect(texts.some((t) => /[一-龥]/.test(t))).toBe(false);
    expect(app.accessibility("id:desktop-calendar")?.label).toMatch(/ traffic, No traffic$/);
    await app.setLocaleSettings({ languages: ["zh-CN"] });
    await app.wait(50);
    expect(app.texts()).toContain("暂无流量");
    expect(app.texts()).toContain("一");
    expect(app.accessibility("id:desktop-calendar")?.label).toMatch(/月流量 暂无流量$/);
  });

  test("signed out it does not show", async () => {
    const { app } = await opened({ account: null, state: "disconnected", connectedAt: null }, { desktopCalendar: "1" });
    await app.wait(100);
    expect(app.windowIds()).not.toContain("desktop-calendar");
  });
});

// ── Appearance: the panel and the desktop month follow the system's light and dark live ────────────────────────────

/** A theme color as `app.viewStyle` and `app.spanStyle` report it: `#rrggbbaa`, lower case. */
function seen(scheme: Scheme, name: TokenName): string {
  const css = value(scheme, name).trim().toLowerCase();
  const hex = /^#([0-9a-f]{6})([0-9a-f]{2})?$/.exec(css);
  if (hex) return `#${hex[1]}${hex[2] ?? "ff"}`;
  const fn = /^rgba?\(([^)]+)\)$/.exec(css);
  if (!fn) throw new Error(`not a color the test reads: ${css}`);
  const [r, g, b, a = "1"] = fn[1].split(",").map((x) => x.trim());
  return "#" + [Number(r), Number(g), Number(b), Math.round(Number(a) * 255)].map((n) => n.toString(16).padStart(2, "0")).join("");
}

/** `expect` with a label: this version of `nsh/test` takes no message, so the label travels in the compared text. */
function same(label: string, actual: unknown, expected: unknown) {
  expect(`${label}: ${String(actual)}`).toBe(`${label}: ${String(expected)}`);
}

const SCHEMES = ["light", "dark"] as const;
const DESKTOPS = ["macos", "windows"] as const;

async function openedAs(platform: (typeof DESKTOPS)[number], colorScheme: Scheme, initial: Partial<Wire> = {}, storage: Record<string, string> = {}) {
  const n = native(initial);
  const app = await open("./TrayHarness.tsx", { ...WINDOW, platform, colorScheme, locale: "en-US", modules: n.modules, storage });
  await app.waitFor("id:icon");
  return app;
}

const borders = (app: Awaited<ReturnType<typeof openedAs>>, id: string) => JSON.stringify(app.viewStyle(id)?.borderColors);
const fourTimes = (color: string) => JSON.stringify(Array(4).fill(color));

describe("panel appearance", () => {
  for (const platform of DESKTOPS)
    test(`${platform}: ink, border, state dot, segments and a picked cell follow light and dark while it is open`, async () => {
      const app = await openedAs(platform, "light");
      await app.press("id:icon");
      await app.waitFor("id:tray-view-month");
      await app.press("id:tray-cell-0-0");
      for (const scheme of ["light", "dark", "light", "dark"] as const) {
        await app.setColorScheme(scheme);
        const at = `${platform} ${scheme}`;
        same(`${at} border`, borders(app, PANEL), fourTimes(seen(scheme, "border")));
        // Windows paints the panel itself; the Mac's is the system's popover material behind it.
        if (platform === "windows") same(`${at} panel`, app.viewStyle(PANEL)?.backgroundColor, seen(scheme, "popover"));
        same(`${at} ink`, app.spanStyle("text:Dingo >> nth=0").color, seen(scheme, "foreground"));
        same(`${at} rate`, app.spanStyle("text:0 B/s >> nth=0").color, seen(scheme, "foreground"));
        same(`${at} caption`, app.spanStyle("text:Connected · 00:00").color, seen(scheme, "muted-foreground"));
        same(`${at} dot`, app.viewStyle("id:tray-dot")?.backgroundColor, seen(scheme, "success"));
        expect(app.layout("id:tray-quit")).toMatchObject({ height: 26, clipped: false });
        same(`${at} segment`, app.viewStyle("id:tray-view-week")?.backgroundColor, seen(scheme, "thumb"));
        same(`${at} picked cell`, JSON.stringify(app.viewStyle("id:tray-cell-0-0")?.borderColors), fourTimes(seen(scheme, "foreground")));
      }
    });

  for (const platform of DESKTOPS)
    test(`${platform}: the state dot is the appearance's own danger, warning and quiet color`, async () => {
      for (const [state, token, extra] of [
        ["connecting", "warning", {}],
        ["error", "destructive", { error: "boom" }],
        ["disconnected", "muted-foreground", {}],
      ] as const) {
        const app = await openedAs(platform, "light", { state, connectedAt: null, ...extra });
        await app.press("id:icon");
        await app.waitFor("id:tray-dot");
        for (const scheme of ["light", "dark"] as const) {
          await app.setColorScheme(scheme);
          same(`${platform} ${state} ${scheme}`, app.viewStyle("id:tray-dot")?.backgroundColor, seen(scheme, token));
        }
      }
    });

  for (const platform of DESKTOPS)
    test(`${platform}: the sign-in button is the brand's ember with its own ink in both appearances`, async () => {
      const app = await openedAs(platform, "light", { account: null, state: "disconnected", connectedAt: null });
      await app.press("id:icon");
      await app.waitFor("id:tray-login");
      for (const scheme of SCHEMES) {
        await app.setColorScheme(scheme);
        same(`${platform} ${scheme} button`, app.viewStyle("id:tray-login")?.backgroundColor, seen(scheme, "brand"));
        same(`${platform} ${scheme} label`, app.spanStyle("text:Sign In").color, seen(scheme, "primary-foreground"));
      }
    });

  test("the month's picked day takes the ink, and today's the brand's ember, in the appearance shown", async () => {
    const app = await openedAs("macos", "light");
    await app.press("id:icon");
    await app.waitFor("id:tray-view-month");
    await app.press("id:tray-view-month");
    await app.press("id:tray-day-10");
    for (const scheme of ["dark", "light"] as const) {
      await app.setColorScheme(scheme);
      expect(app.layout("id:tray-quit")).toMatchObject({ height: 26, clipped: false });
      same(`month segment ${scheme}`, app.viewStyle("id:tray-view-month")?.backgroundColor, seen(scheme, "thumb"));
      same(`picked ${scheme}`, JSON.stringify(app.viewStyle("id:tray-day-10")?.borderColors), fourTimes(seen(scheme, "foreground")));
    }
  });
});

describe("desktop month appearance", () => {
  test("its border and ink follow light and dark while it is shown", async () => {
    const app = await openedAs("macos", "light", { state: "disconnected", connectedAt: null }, { desktopCalendar: "1" });
    await app.waitFor("id:desktop-calendar");
    for (const scheme of ["light", "dark", "light"] as const) {
      await app.setColorScheme(scheme);
      same(`${scheme} border`, borders(app, "id:desktop-calendar"), fourTimes(seen(scheme, "border")));
      same(`${scheme} summary`, app.spanStyle("text:No traffic").color, seen(scheme, "muted-foreground"));
      same(`${scheme} weekday`, app.spanStyle("text:Mo").color, seen(scheme, "muted-foreground"));
    }
  });
});

// ── Keyboard, focus and screen readers ─────────────────────────────────────────────────────────────────────────────

describe("keyboard", () => {
  // Hardware keys do not reach a view's `onKeyDown` in `nsh test` (`app.keyboard.press` is for shortcuts, menus and
  // inputs), so the arrow keys' stepping is read here where it is worked out.
  test("arrow keys step one cell, Home and End go to the row's ends, and nothing moves past an edge", () => {
    // The week: 24 hours by 7 days.
    expect(gridMove("ArrowRight", 0, 24, 168)).toBe(1);
    expect(gridMove("ArrowLeft", 5, 24, 168)).toBe(4);
    expect(gridMove("ArrowDown", 5, 24, 168)).toBe(29);
    expect(gridMove("ArrowUp", 29, 24, 168)).toBe(5);
    expect(gridMove("ArrowLeft", 24, 24, 168)).toBe(24);
    expect(gridMove("ArrowRight", 23, 24, 168)).toBe(23);
    expect(gridMove("ArrowUp", 3, 24, 168)).toBe(3);
    expect(gridMove("ArrowDown", 165, 24, 168)).toBe(165);
    expect(gridMove("Home", 30, 24, 168)).toBe(24);
    expect(gridMove("End", 30, 24, 168)).toBe(47);
  });

  test("it skips the blank days of a month, and stops where there is no day to go to", () => {
    // March 2026 starts on a Sunday: six blanks lead the first row, 31 days follow, the last row has 5 of 42 left blank.
    const day = (i: number) => i >= 6 && i < 37;
    expect(gridMove("ArrowLeft", 8, 7, 42, day)).toBe(7);
    // Left and right stay in their row: the Sunday that ends the first row is its only day.
    expect(gridMove("ArrowLeft", 7, 7, 42, day)).toBe(7);
    expect(gridMove("ArrowLeft", 6, 7, 42, day)).toBe(6);
    expect(gridMove("Home", 8, 7, 42, day)).toBe(7);
    expect(gridMove("Home", 10, 7, 42, day)).toBe(7);
    expect(gridMove("End", 35, 7, 42, day)).toBe(36);
    expect(gridMove("ArrowRight", 36, 7, 42, day)).toBe(36);
    expect(gridMove("ArrowDown", 8, 7, 42, day)).toBe(15);
    expect(gridMove("ArrowDown", 31, 7, 42, day)).toBe(31);
    expect(gridMove("ArrowUp", 8, 7, 42, day)).toBe(8);
  });

  test("other keys do not move it", () => {
    for (const key of ["Enter", " ", "Tab", "a", "PageDown", "Escape"]) expect(gridMove(key, 5, 24, 168)).toBeNull();
  });
});

// ── The connect switch: its thumb and track, as the real component draws them, in both appearances ───────────────

type Rgba = [number, number, number, number];

/** A color as the app reports it (`#rrggbbaa`). */
function channels(hex: string): Rgba {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/.exec(hex);
  if (!m) throw new Error(`not a color the test reads: ${hex}`);
  return [parseInt(m[1], 16), parseInt(m[2], 16), parseInt(m[3], 16), parseInt(m[4], 16) / 255];
}

function laid(top: Rgba, under: Rgba): Rgba {
  const a = top[3] + under[3] * (1 - top[3]);
  const mix = (i: number) => (top[i] * top[3] + under[i] * under[3] * (1 - top[3])) / (a || 1);
  return [mix(0), mix(1), mix(2), a];
}

/** The WCAG contrast of `ink` over `under`, the layers bottom first, the first of them opaque and each next one laid on it. */
function contrast(ink: string, ...under: string[]): number {
  const ground = under.map(channels).reduce((below, layer) => laid(layer, below));
  const top = laid(channels(ink), ground);
  const light = ([r, g, b]: Rgba) => {
    const f = (c: number) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const [hi, lo] = [light(top), light(ground)].sort((a, b) => b - a);
  return (hi + 0.05) / (lo + 0.05);
}

describe("the connect switch", () => {
  const GRAPHIC = 3;
  for (const platform of DESKTOPS)
    for (const scheme of SCHEMES)
      for (const [state, macTrack, windowsTrack] of [["disconnected", "tray-switch-off", "faint"], ["connected", "tray-switch-on", "brand"]] as const)
        test(`${platform} ${scheme}, ${state}: the thumb is ${GRAPHIC}:1 on the track, and the track on the panel`, async () => {
          const app = await openedAs(platform, scheme, state === "connected" ? {} : { state: "disconnected", connectedAt: null });
          await app.press("id:icon");
          await app.waitFor("id:tray-toggle");
          const at = `${platform} ${scheme} ${state}`;
          expect(app.accessibility("id:tray-toggle")).toMatchObject({ role: "switch", checked: state === "connected" ? "true" : "false" });
          const track = app.viewStyle("id:tray-toggle")?.backgroundColor ?? "";
          const thumb = app.viewStyle("id:tray-toggle-thumb")?.backgroundColor ?? "";
          same(`${at} track`, track, seen(scheme, platform === "macos" ? macTrack : windowsTrack));
          const whiteOff = platform === "windows" && state === "disconnected";
          same(`${at} thumb`, thumb, whiteOff ? "#ffffffff" : seen(scheme, "primary-foreground"));
          if (platform === "macos") {
            // Adjacent pixels sampled at (525, 58) in the 2x trayFinalNative captures.
            const material = scheme === "dark" ? "#666767ff" : "#dcddddff";
            same(`${at} track opacity`, channels(track)[3], 1);
            expect(contrast(track, material) >= GRAPHIC).toBe(true);
            expect(contrast(thumb, material, track) >= GRAPHIC).toBe(true);
          }
          const ground = seen(scheme, "popover");
          const onTrack = contrast(thumb, ground, track);
          const onPanel = contrast(track, ground);
          expect(onTrack >= GRAPHIC ? "ok" : `${at}: the thumb is ${onTrack.toFixed(2)}:1 on the track`).toBe("ok");
          expect(onPanel >= GRAPHIC ? "ok" : `${at}: the track is ${onPanel.toFixed(2)}:1 on the panel`).toBe("ok");
        });

  test("it keeps its role, its name and its press", async () => {
    const { app, n } = await opened({ state: "disconnected", connectedAt: null }, {}, "en");
    await app.press("id:icon");
    await app.waitFor("id:tray-toggle");
    expect(app.accessibility("id:tray-toggle")).toMatchObject({ role: "switch", name: "Connect", checked: "false", disabled: false });
    await app.press("id:tray-toggle");
    await app.waitUntil(() => n.log.includes("connect"));
    expect(app.accessibility("id:tray-toggle")?.checked).toBe("true");
  });
});

// The keys, sent to the real grid: a view's `onKeyDown` does not hear hardware keys in `nsh test`, so `HeatHarness.tsx` holds
// the grid's own handler and sends it the key when a button (no Tab stop, so the focus stays) is pressed. What is read
// afterwards is the real cells: which one the keyboard focus is on (Return picks it), and where a Tab goes from there (a
// grid is one Tab stop, and it is where the focus is).
describe("keyboard focus in the heat map", () => {
  // Wednesday 18 March 2026, 15:30: the week's running hour is Wed 15:00, and the month's today is the 18th.
  const NOW = new Date(2026, 2, 18, 15, 30).getTime();

  async function grid(view: "week" | "month") {
    const app = await open("./HeatHarness.tsx", { platform: "macos", width: 340, height: 560, locale: "en-US", clock: { time: NOW } });
    app.clock!.pause();
    await app.waitFor("id:tray-view-month");
    if (view === "month") await app.press("id:tray-view-month");
    await app.waitFor(view === "week" ? "id:tray-cell-0-0" : "id:tray-day-10");
    // The selected tab is the only stop in the list. The next Tab enters the grid.
    await app.type("id:before", "x");
    await app.keyboard.press("tab");
    await app.keyboard.press(view === "week" ? "right" : "left");
    expect(app.accessibility(view === "week" ? "id:tray-view-month" : "id:tray-view-week")?.selected).toBe(true);
    await app.keyboard.press(view === "week" ? "home" : "end");
    expect(app.accessibility(`id:tray-view-${view}`)?.selected).toBe(true);
    await app.keyboard.press("tab");
    return app;
  }

  type App = Awaited<ReturnType<typeof grid>>;
  /** The key goes to the grid by a menu shortcut (`HeatHarness.tsx` lists them), which leaves the keyboard focus where it is. */
  const SHORTCUT: Record<string, string> = {
    ArrowLeft: "mod+1", ArrowRight: "mod+2", ArrowUp: "mod+3", ArrowDown: "mod+4", Home: "mod+5", End: "mod+6", PageDown: "mod+7",
    "End+control": "mod+8", "ArrowRight+alt": "mod+9", "ArrowRight+platform": "mod+0",
  };
  const send = async (app: App, key: string, held?: "control" | "alt" | "platform") => {
    await app.keyboard.press(SHORTCUT[held ? `${key}+${held}` : key]);
  };

  const WEEK = (day: number, hour: number) => `tray-cell-${day}-${hour}`;
  const cellsOf = (view: "week" | "month") => (view === "week" ? [...Array(7).keys()].flatMap((d) => [...Array(24).keys()].map((h) => WEEK(d, h))) : [...Array(42).keys()].map((i) => `tray-day-${i}`));

  /** The cell with the keyboard focus: Return picks it (and Return again lets it go), so the picked one is where the focus is. */
  async function focused(app: App, view: "week" | "month"): Promise<string | null> {
    await app.keyboard.press("enter");
    const hit = cellsOf(view).filter((id) => app.shows(`id:${id}`) && app.accessibility(`id:${id}`)?.selected);
    for (const id of hit) await app.keyboard.press("enter");
    return hit.length === 1 ? hit[0] : null;
  }

  /** Where a Tab goes from the focus now: Return presses what has it, and the button after the grid counts the presses. */
  async function tabLandsOnAfter(app: App): Promise<boolean> {
    await app.keyboard.press("tab");
    await app.keyboard.press("enter");
    const pressed = app.texts().includes("after 1");
    await app.keyboard.press("shift+tab");
    return pressed;
  }

  test("the week: Tab stops on the running hour, Home and End go to the row's ends, and the arrows step", async () => {
    const app = await grid("week");
    expect(await focused(app, "week")).toBe(WEEK(2, 15));
    await send(app, "End");
    expect(await focused(app, "week")).toBe(WEEK(2, 23));
    await send(app, "Home");
    expect(await focused(app, "week")).toBe(WEEK(2, 0));
    await send(app, "ArrowRight");
    expect(await focused(app, "week")).toBe(WEEK(2, 1));
    await send(app, "ArrowDown");
    expect(await focused(app, "week")).toBe(WEEK(3, 1));
    await send(app, "ArrowLeft");
    expect(await focused(app, "week")).toBe(WEEK(3, 0));
    await send(app, "ArrowUp");
    expect(await focused(app, "week")).toBe(WEEK(2, 0));
  });

  test("the week: past an edge the focus stays, and a key with a shortcut modifier or another key does not move it", async () => {
    const app = await grid("week");
    await send(app, "Home");
    await send(app, "ArrowLeft");
    expect(await focused(app, "week")).toBe(WEEK(2, 0));
    await send(app, "ArrowUp");
    await send(app, "ArrowUp");
    expect(await focused(app, "week")).toBe(WEEK(0, 0));
    await send(app, "ArrowUp");
    expect(await focused(app, "week")).toBe(WEEK(0, 0));
    await send(app, "End", "control");
    await send(app, "ArrowRight", "alt");
    await send(app, "ArrowRight", "platform");
    await send(app, "PageDown");
    expect(await focused(app, "week")).toBe(WEEK(0, 0));
  });

  test("the week stays one Tab stop wherever the focus moves: the next Tab leaves the grid, and Shift+Tab comes back to the cell", async () => {
    const app = await grid("week");
    await send(app, "End");
    await send(app, "ArrowDown");
    expect(await focused(app, "week")).toBe(WEEK(3, 23));
    expect(await tabLandsOnAfter(app)).toBe(true);
    // Back from the button, the stop is the cell the focus left, not the running hour.
    expect(await focused(app, "week")).toBe(WEEK(3, 23));
  });

  test("the month: Tab stops on today, Home and End go to the row's ends, and blank days are passed over", async () => {
    // March 2026 starts on a Sunday: six blanks lead the first row (Monday first), the 1st is cell 6, the 18th cell 23.
    const app = await grid("month");
    expect(await focused(app, "month")).toBe("tray-day-23");
    await send(app, "End");
    expect(await focused(app, "month")).toBe("tray-day-27");
    await send(app, "Home");
    expect(await focused(app, "month")).toBe("tray-day-21");
    await send(app, "ArrowUp");
    await send(app, "ArrowUp");
    expect(await focused(app, "month")).toBe("tray-day-7");
    // Up from the 2nd is a blank: the focus stays; left of the 2nd is the 1st's row's Sunday, which is the 2nd's row start.
    await send(app, "ArrowUp");
    expect(await focused(app, "month")).toBe("tray-day-7");
    await send(app, "ArrowLeft");
    expect(await focused(app, "month")).toBe("tray-day-7");
    await send(app, "ArrowRight");
    expect(await focused(app, "month")).toBe("tray-day-8");
    await send(app, "ArrowDown");
    expect(await focused(app, "month")).toBe("tray-day-15");
  });

  test("the month stays one Tab stop too", async () => {
    const app = await grid("month");
    await send(app, "End");
    expect(await focused(app, "month")).toBe("tray-day-27");
    expect(await tabLandsOnAfter(app)).toBe(true);
    expect(await focused(app, "month")).toBe("tray-day-27");
  });
});

describe("screen readers", () => {
  test("the cells are buttons that say their hour and traffic, and the picked one says so", async () => {
    const app = await openedAs("macos", "light");
    await app.press("id:icon");
    await app.waitFor("id:tray-cell-0-0");
    const cell = app.accessibility("id:tray-cell-0-0")!;
    expect(cell.role).toBe("button");
    expect(cell.name).toBe("Mon 0:00, 0 B");
    expect(cell.selected).toBe(false);
    await app.press("id:tray-cell-0-0");
    expect(app.accessibility("id:tray-cell-0-0")!.selected).toBe(true);
    await app.press("id:tray-cell-0-0");
    expect(app.accessibility("id:tray-cell-0-0")!.selected).toBe(false);
  });

  test("the grid is a named group with the keyboard's hint, and the view switch is a tab list", async () => {
    const app = await openedAs("windows", "dark");
    await app.press("id:icon");
    await app.waitFor("id:tray-view-month");
    expect(app.accessibility("role:group[This week]")).not.toBeNull();
    expect(app.accessibility("role:tablist[Heat map view]")).not.toBeNull();
    expect(app.accessibility("id:tray-view-week")).toMatchObject({ role: "tab", selected: true });
    expect(app.accessibility("id:tray-view-month")).toMatchObject({ role: "tab", selected: false });
    await app.press("id:tray-view-month");
    expect(app.accessibility("id:tray-view-month")).toMatchObject({ role: "tab", selected: true });
    expect(app.accessibility(`role:group[${monthName(new Date().getMonth() + 1, "en")}]`)).not.toBeNull();
  });

  test("a day of the month says its date and traffic, and a blank one is left out", async () => {
    const app = await openedAs("macos", "light");
    await app.press("id:icon");
    await app.waitFor("id:tray-view-month");
    await app.press("id:tray-view-month");
    const day = app.accessibility("id:tray-day-10")!;
    expect(day.role).toBe("button");
    expect(day.name).toMatch(/^[A-Z][a-z]{2} \d+, /);
    expect(app.accessibility("id:tray-day-10")!.selected).toBe(false);
  });

  test("the desktop month is a button that names the month and its traffic", async () => {
    const app = await openedAs("macos", "light", { state: "disconnected", connectedAt: null }, { desktopCalendar: "1" });
    await app.waitFor("id:desktop-calendar");
    const node = app.accessibility("id:desktop-calendar")!;
    expect(node.role).toBe("button");
    expect(node.name).toMatch(/ traffic, No traffic$/);
  });

});
