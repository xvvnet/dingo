// `nsh test` for the rate waveform (src/ui/Wave.tsx): a finger reading and scrubbing it on the phone, the mouse and
// keyboard on the desktop, and the arithmetic under both (src/ui/waveMath.ts). A fake native module stands in for
// `Dingo.request`; the app's clock is manual, so rates and times are the ones each test sets.
//
// The chart is 358 points wide on the phone (60 s across it, so a point is about 0.17 s) and 410 on the desktop.

import { describe, expect, open, test } from "nsh/test";
import { DARK, drawLight, lightsAt, RESTING, stepLight, type Light } from "./src/ui/connectingLight";
import { inkFor, keyCommand, sideways, stepReading } from "./src/ui/Wave";
import { value } from "./src/ui/palette";
import { fixed } from "./src/ui/tokens";
import { atOf, bytesBetween, curveY, lines, MAX_POINTS, nearestAt, stepFrom, thin, trace, valueAt, xOf } from "./src/ui/waveMath";

type App = Awaited<ReturnType<typeof open>>;

const PHONE = { platform: "ios", width: 390, height: 844, locale: "zh-CN", safeArea: { top: 47, bottom: 34, left: 0, right: 0 } } as const;
const DESKTOP = { platform: "macos", width: 410, height: 540, locale: "zh-CN" } as const;
const WAVE = "id:rate-wave";
const MB = 1024 * 1024;

/** A stand-in for `Dingo.request`: the typed snapshot, with byte counters the test moves. */
function fakeNative() {
  const wire: Record<string, unknown> = {
    configured: true,
    account: "me@example.com",
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 3,
    reporting: false,
    error: null,
    serverUrl: "https://dingo.example.com",
    serverKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    hasDefaultServer: true,
    isCustomServer: false,
  };
  const request = (req: Record<string, unknown>) => {
    if (req.action === "connect") {
      wire.state = "connected";
      wire.connectedAt = Date.now();
    }
    return { kind: "snapshot", snapshot: wire };
  };
  // Exercise cursor interpolation across the two-second gaps of a status-only host.
  return { wire, modules: { "dingo-native": { "Dingo.request": request, "Dingo.traffic": () => null } } };
}

/**
 * Connects, then has the tunnel move `rate(k)` bytes per second down through each 2-second step k, `steps` times. The
 * bytes arrive every half second, so whenever native is polled the rate it works out is the step's, give or take the
 * poll's timing (assertions on rates leave room for it).
 */
async function flowing(options: Record<string, unknown>, rate: (k: number) => number, steps: number) {
  const native = fakeNative();
  const app = await open("./App.tsx", { ...options, modules: native.modules, clock: {} });
  await app.waitFor("id:connect-toggle");
  await app.press("id:connect-toggle");
  await app.waitFor("text:已连接");
  for (let k = 0; k < steps; k += 1) {
    for (let q = 0; q < 4; q += 1) {
      (native.wire.downloaded as number) += rate(k) * 0.5;
      await app.wait(500);
    }
  }
  // The app animates the rate it shows from poll to poll, a frame at a time, so on a running clock every step that waits
  // for it to be quiet (a gesture, a press) lets seconds pass and the window slides under what the test just read. The
  // chart is read at a moment of its own: hold the clock there, and move it with `later`.
  app.clock!.pause();
  return app;
}

/**
 * Like `flowing`, but for an exact peak: native's counter is advanced by `bytesPerSecond` for each two-second status
 * poll after the first one (which only sets the baseline), and the clock is held right after connecting so the polls are
 * exactly two seconds apart. No test traffic step can then race the app's poll boundary and produce a five-slice poll
 * (1.25 MB/s) or a short one.
 */
async function flowingByPolls(options: Record<string, unknown>, bytesPerSecond: number, steps: number) {
  const native = fakeNative();
  const request = native.modules["dingo-native"]["Dingo.request"];
  let polled = false;
  native.modules["dingo-native"]["Dingo.request"] = (req: Record<string, unknown>) => {
    if (req.action === "status" && typeof native.wire.connectedAt === "number") {
      if (polled) native.wire.downloaded = (native.wire.downloaded as number) + bytesPerSecond * 2;
      else polled = true;
    }
    return request(req);
  };
  const app = await open("./App.tsx", { ...options, modules: native.modules, clock: {} });
  await app.waitFor("id:connect-toggle");
  await app.press("id:connect-toggle");
  await app.waitFor("text:已连接");
  app.clock!.pause();
  for (let k = 0; k < steps; k += 1) await app.clock!.runFor(2000);
  return app;
}

/** Lets `ms` of the app's time pass, as the running clock would; the clock `flowing` returns is held. */
const later = (app: App, ms: number) => app.clock!.runFor(ms);

/** Whether `a` is within `tolerance` of `b`. */
const near = (a: number, b: number, tolerance: number) => Math.abs(a - b) <= tolerance;
/** How far a rate may be off the one that was set: polls land a little early or late. */
const RATE = 0.4 * MB;

const STEADY = () => 1 * MB;
/** Half a minute at 1 MB/s, then half a minute at 3 MB/s (30 steps). */
const STEP = (k: number) => (k < 15 ? 1 : 3) * MB;

/** The reading beside the line, or null: how long ago it is (seconds) and its two rates (bytes per second). */
function reading(app: App): { ago: number; down: number; up: number } | null {
  if (!app.shows("id:wave-tip")) return null;
  const texts = app.texts();
  for (let i = 0; i + 2 < texts.length; i += 1) {
    if (!texts[i + 1].startsWith("↓ ") || !texts[i + 2].startsWith("↑ ")) continue;
    const ago = /^现在$/.test(texts[i]) ? 0 : seconds(texts[i]);
    if (ago === null) continue;
    return { ago, down: rate(texts[i + 1].slice(2)), up: rate(texts[i + 2].slice(2)) };
  }
  return null;
}

/** "12 秒前" is 12, "3.5 分钟前" is 210. */
function seconds(text: string): number | null {
  const m = /^(\d+(?:\.\d+)?) (秒|分钟)前$/.exec(text);
  return m ? Number(m[1]) * (m[2] === "秒" ? 1 : 60) : null;
}

/** "1.00 MB/s" is 1048576. */
function rate(text: string): number {
  const m = /^(\d+(?:\.\d+)?) ([KMG]?B)\/s$/.exec(text)!;
  return Number(m[1]) * { B: 1, KB: 1024, MB: MB, GB: 1024 * MB }[m[2] as "B" | "KB" | "MB" | "GB"];
}

/** The selection's text ("已选 24 秒 · ↓ 24.0 MB · ↑ 0 B"), or null. */
function selection(app: App): string | null {
  return app.shows("id:wave-selection") ? (app.texts().find((s) => s.startsWith("已选")) ?? null) : null;
}

/** A finger's steps over the chart: where in its width (0 to 1) it goes down, moves to, or lifts. */
function finger(id: number, ...actions: ({ down: number } | { to: number } | "up" | "cancel" | { rest: number })[]) {
  return {
    id,
    actions: actions.map((a) => {
      if (a === "up") return { type: "up" as const };
      if (a === "cancel") return { type: "cancel" as const };
      if ("rest" in a) return { type: "pause" as const, duration: a.rest };
      if ("down" in a) return { type: "down" as const, target: WAVE, position: { x: a.down * 358, y: 60 } };
      return { type: "move" as const, position: { x: a.to * 358, y: 61 } };
    }),
  };
}

describe("the arithmetic", () => {
  const at = (n: number) => 1_000_000 + n * 1000;

  test("rates between samples are read along the line between them, and held at its ends", () => {
    const points = [
      { at: at(0), down: 100, up: 0 },
      { at: at(2), down: 300, up: 20 },
      { at: at(4), down: 100, up: 40 },
    ];
    expect(valueAt([], at(1))).toBeNull();
    expect(valueAt(points, at(-5))).toEqual({ down: 100, up: 0 });
    expect(valueAt(points, at(0))).toEqual({ down: 100, up: 0 });
    expect(valueAt(points, at(1))).toEqual({ down: 200, up: 10 });
    expect(valueAt(points, at(2))).toEqual({ down: 300, up: 20 });
    expect(valueAt(points, at(3))).toEqual({ down: 200, up: 30 });
    expect(valueAt(points, at(9))).toEqual({ down: 100, up: 40 });
    expect(valueAt([points[1]], at(0))).toEqual({ down: 300, up: 20 });
    // Two samples at the same instant do not divide by zero.
    const same = [points[0], { ...points[0], down: 500 }];
    expect(Number.isFinite(valueAt(same, at(0))!.down)).toBe(true);
  });

  test("the nearest sample is found by time", () => {
    const points = [at(0), at(2), at(4)].map((a) => ({ at: a, down: 0, up: 0 }));
    expect(nearestAt([], at(1))).toBe(-1);
    expect(nearestAt(points, at(2.9))).toBe(1);
    expect(nearestAt(points, at(3.1))).toBe(2);
  });

  test("a marker's height is the drawn line's, not the sample's: it is on the curve at any x", () => {
    const pts: [number, number][] = [
      [0, 50],
      [40, 10],
      [80, 90],
      [120, 30],
      [160, 70],
      [200, 20],
    ];
    // Record what `trace` draws, then walk each of its quadratics and compare.
    const drawn: { from: [number, number]; control?: [number, number]; to: [number, number] }[] = [];
    let cursor: [number, number] = [0, 0];
    trace(
      {
        moveTo: (x, y) => (cursor = [x, y]),
        lineTo: (x, y) => {
          drawn.push({ from: cursor, to: [x, y] });
          cursor = [x, y];
        },
        quadraticCurveTo: (cx, cy, x, y) => {
          drawn.push({ from: cursor, control: [cx, cy], to: [x, y] });
          cursor = [x, y];
        },
      },
      pts,
      true,
    );
    expect(drawn.length).toBeGreaterThan(3);
    let checked = 0;
    for (const piece of drawn) {
      for (let i = 0; i <= 20; i += 1) {
        const t = i / 20;
        const u = 1 - t;
        const c = piece.control ?? [(piece.from[0] + piece.to[0]) / 2, (piece.from[1] + piece.to[1]) / 2];
        const x = u * u * piece.from[0] + 2 * u * t * c[0] + t * t * piece.to[0];
        const y = u * u * piece.from[1] + 2 * u * t * c[1] + t * t * piece.to[1];
        expect(Math.abs(curveY(pts, x) - y)).toBeLessThan(0.05);
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(60);
    // At a sample the line is not through it, which is why a marker cannot sit on the sample.
    expect(Math.abs(curveY(pts, 80) - 90)).toBeGreaterThan(10);
    // Beyond the ends it is the end's.
    expect(curveY(pts, -20)).toBe(50);
    expect(curveY(pts, 999)).toBe(20);
    expect(curveY([[5, 7]], 100)).toBe(7);
    expect(Number.isNaN(curveY([], 1))).toBe(true);
  });

  test("x and time map to each other, and an x off the chart is its edge", () => {
    const d = { from: 1000, to: 61_000 };
    expect(xOf(d, 31_000, 400)).toBe(200);
    expect(atOf(d, 200, 400)).toBe(31_000);
    expect(atOf(d, -50, 400)).toBe(1000);
    expect(atOf(d, 9999, 400)).toBe(61_000);
    expect(atOf({ from: 5, to: 5 }, 10, 0)).toBe(5);
  });

  test("long spans are averaged into buckets and totals come from the rates", () => {
    const points = Array.from({ length: 1000 }, (_, i) => ({ at: i * 1000, down: i % 2 ? 100 : 300, up: 10 }));
    const thinned = thin(points, 0, 1_000_000);
    expect(thinned.length).toBeLessThanOrEqual(MAX_POINTS);
    expect(thinned.every((p) => Math.abs(p.down - 200) <= 100)).toBe(true);
    expect(thin(points.slice(0, 10), 0, 10_000)).toHaveLength(10);
    // 4 s at 100 B/s, ended by the points at 2 s and 4 s.
    const steady = [0, 2000, 4000].map((a) => ({ at: a, down: 100, up: 5 }));
    expect(bytesBetween(steady, 0, 4000)).toEqual({ down: 400, up: 20 });
    expect(bytesBetween(steady, 1000, 3000)).toEqual({ down: 200, up: 10 });
    expect(bytesBetween(steady, 9000, 9500)).toEqual({ down: 0, up: 0 });
  });

  test("the lines are scaled to the chart, one sample is flat from the left edge", () => {
    const d = { from: 0, to: 1000, points: [{ at: 500, down: 50, up: 0 }] };
    const { pd, pu } = lines(d, { down: 100, up: 100 }, 200, 152);
    expect(pd).toHaveLength(2);
    expect(pd[0][0]).toBe(0);
    expect(pd[1][0]).toBe(100);
    expect(pd[0][1]).toBe(pd[1][1]);
    expect(pu[1][1]).toBeGreaterThanOrEqual(pd[1][1]);
  });
});

describe("the connecting light", () => {
  /** Charts from a phone in a narrow split view to an iPad's column, and the desktop's. */
  const SIZES = [
    [240, 128],
    [288, 128],
    [358, 128],
    [410, 132],
    [560, 184],
  ] as const;
  const PHASES = Array.from({ length: 101 }, (_, i) => i / 100);

  /** What `drawLight` fills, in the chart's own points, with the strength it is drawn at. */
  function fills(light: Light, w: number, h: number) {
    const out: { left: number; right: number; top: number; bottom: number; alpha: number }[] = [];
    let at = { x: 0, y: 0, sy: 1 };
    const gradient = { addColorStop() {} };
    const cx = {
      globalAlpha: 1,
      fillStyle: "",
      save: () => (at = { x: 0, y: 0, sy: 1 }),
      restore: () => (at = { x: 0, y: 0, sy: 1 }),
      translate: (x: number, y: number) => (at = { ...at, x, y }),
      scale: (_: number, sy: number) => (at = { ...at, sy }),
      createLinearGradient: () => gradient,
      createRadialGradient: () => gradient,
      fillRect(x: number, y: number, fw: number, fh: number) {
        out.push({ left: at.x + x, right: at.x + x + fw, top: at.y + y * at.sy, bottom: at.y + (y + fh) * at.sy, alpha: this.globalAlpha });
      },
    };
    drawLight(cx as unknown as Parameters<typeof drawLight>[0], light, w, h, inkFor(false));
    return out;
  }

  test("no size of chart and no moment of its course cuts it off", () => {
    for (const [w, h] of SIZES) {
      for (const phase of PHASES) {
        const drawn = fills({ level: 1, phase }, w, h);
        expect(drawn.length).toBeGreaterThan(0);
        for (const r of drawn) {
          expect(r.left).toBeGreaterThanOrEqual(-0.001);
          expect(r.right).toBeLessThanOrEqual(w + 0.001);
          expect(r.top).toBeGreaterThanOrEqual(-0.001);
          expect(r.bottom).toBeLessThanOrEqual(h + 0.001);
        }
      }
    }
    // The glow fades to nothing at its rim, in both appearances.
    for (const light of [false, true]) expect(inkFor(light).connecting.at(-1)).toMatch(/,0\)$/);
  });

  test("it is as bright at every moment, and a light sets out and arrives unseen", () => {
    for (const phase of PHASES) {
      const { lights } = lightsAt(phase, 358, 128);
      expect(near(lights[0].strength + lights[1].strength, 1, 1e-6)).toBe(true);
    }
    expect(near(lightsAt(0, 358, 128).lights[0].strength, 0, 1e-6)).toBe(true);
    expect(near(lightsAt(0.9999, 358, 128).lights[0].strength, 0, 1e-6)).toBe(true);
    // At rest: one whole light in the middle.
    expect(lightsAt(RESTING.phase, 358, 128).lights[1]).toEqual({ x: 179, strength: 1 });
  });

  test("nothing is drawn without a connection coming up, and a stall or a clock set back does not make it jump", () => {
    expect(fills(DARK, 358, 128)).toEqual([]);
    expect(stepLight(DARK, false, 33)).toBe(DARK);
    const lit = { level: 0.5, phase: 0.4 };
    expect(stepLight(lit, true, -3_600_000)).toEqual(lit);
    expect(stepLight(lit, true, 60_000).phase - lit.phase).toBeLessThan(0.05);
    // The cycle goes round.
    expect(stepLight({ level: 1, phase: 0.999 }, true, 33).phase).toBeLessThan(0.05);
  });
});

describe("a finger on the phone", () => {
  test("the line, the numbers and the span follow the finger from the first move to the lift", async () => {
    const app = await flowing(PHONE, STEP, 30);
    expect(reading(app)).toBeNull();
    await app.touch([finger(1, { down: 0.9 }, { to: 0.85 })]);
    // Each move reads the moment under the finger: its time across the 60 s chart, and what the rate was then.
    let before = reading(app)!;
    expect(before).not.toBeNull();
    expect(near(before.ago, 9, 1)).toBe(true);
    expect(near(before.down, 3 * MB, RATE)).toBe(true);
    expect(selection(app)).toMatch(/^已选 3 秒 · ↓ [89]\.\d+ MB/);
    for (const [x, ago] of [
      [0.7, 18],
      [0.6, 24],
      [0.4, 36],
      [0.2, 48],
      [0.1, 54],
    ] as const) {
      await app.touch([finger(1, { to: x })]);
      const now = reading(app)!;
      expect(now.ago).toBeGreaterThan(before.ago);
      expect(Math.abs(now.ago - ago)).toBeLessThanOrEqual(1.2);
      before = now;
    }
    // The span has grown with the finger; lifting keeps it and its totals and puts the line away.
    expect(selection(app)).toMatch(/^已选 4\d 秒/);
    await app.touch([finger(1, "up")]);
    expect(reading(app)).toBeNull();
    expect(selection(app)).toMatch(/^已选 4\d 秒 · ↓ \d+\.\d MB · ↑ 0 B$/);
    // The clear button's cross is a drawn icon, not a typed `✕`.
    expect(app.texts().filter((t) => t === "✕")).toHaveLength(0);
    await app.press("id:wave-selection-clear");
    await app.waitFor("id:wave-selection", { state: "gone" });

    // The rate steps from 1 to 3 MB/s about 30 s ago: sweep back across it (to the left) in small moves.
    await app.touch([finger(1, { down: 0.62 }, { to: 0.6 })]);
    const seen: number[] = [];
    for (let i = 0; i < 12; i += 1) {
      await app.touch([finger(1, { to: 0.6 - i * 0.01 })]);
      seen.push(reading(app)!.down);
    }
    await app.touch([finger(1, "up")]);
    expect(seen[0]).toBeGreaterThan(2.5 * MB);
    expect(seen[seen.length - 1]).toBeLessThan(1.5 * MB);
    // No move of the finger jumps by the whole step (2 MB/s) between two samples: it passes through what is between.
    for (let i = 1; i < seen.length; i += 1) expect(Math.abs(seen[i] - seen[i - 1])).toBeLessThan(1.1 * MB);
    // And it does pass through: a ramp, not a switch.
    const between = seen.filter((v) => v > 1.1 * MB && v < 2.9 * MB);
    expect(new Set(between.map((v) => Math.round(v / 1024))).size).toBeGreaterThanOrEqual(3);
  });

  test("a finger that goes up or down is left to the page; one that rests reads, and moving on selects from there", async () => {
    const app = await flowing(PHONE, STEADY, 20);
    await app.touch([finger(1, { down: 0.8 }, { to: 0.8 })]);
    await app.touch([{ id: 1, actions: [{ type: "move", position: { x: 0.8 * 358, y: 100 } }, { type: "move", position: { x: 0.8 * 358, y: 140 } }, { type: "up" }] }]);
    expect(reading(app)).toBeNull();
    expect(selection(app)).toBeNull();

    await app.touch([finger(1, { down: 0.8 }, { rest: 250 })]);
    const held = reading(app)!;
    expect(near(held.ago, 12, 1)).toBe(true);
    expect(selection(app)).toBeNull();
    // The window of time does not slide under a resting finger.
    await later(app, 3000);
    expect(reading(app)!.ago).toBe(held.ago);
    await app.touch([finger(1, { to: 0.6 }, { to: 0.5 })]);
    expect(near(reading(app)!.ago, 30, 1)).toBe(true);
    expect(selection(app)).toMatch(/^已选 1\d 秒/);
    await app.touch([finger(1, "up")]);
    expect(reading(app)).toBeNull();
    expect(selection(app)).not.toBeNull();
  });

  test("the system taking the touch away puts back what was there; a second finger changes nothing", async () => {
    const app = await flowing(PHONE, STEADY, 20);
    await app.touch([finger(1, { down: 0.9 }, { to: 0.7 }, { to: 0.6 }, "up")]);
    const kept = selection(app);
    expect(kept).not.toBeNull();
    await app.touch([finger(2, { down: 0.4 }, { to: 0.3 }, { to: 0.2 })]);
    expect(selection(app)).not.toBe(kept);
    expect(reading(app)).not.toBeNull();
    const first = reading(app)!;
    await app.touch([finger(3, { down: 0.9 }, { to: 0.1 })]);
    expect(reading(app)!.ago).toBe(first.ago);
    await app.touch([finger(3, "up"), finger(2, "cancel")]);
    expect(reading(app)).toBeNull();
    expect(selection(app)).toBe(kept);
    // Cancelled with nothing selected before, there is nothing after.
    await app.press("id:wave-selection-clear");
    await app.waitFor("id:wave-selection", { state: "gone" });
    await app.touch([finger(4, { down: 0.4 }, { to: 0.3 }, "cancel")]);
    expect(selection(app)).toBeNull();
    expect(reading(app)).toBeNull();
  });

  test("a tap reads the moment it touched and keeps it on the data; a tap on it puts it away; a new range starts clean", async () => {
    const app = await flowing(PHONE, STEADY, 20);
    await app.touch([finger(1, { down: 0.8 }, "up")]);
    const tapped = reading(app)!;
    expect(near(tapped.ago, 12, 1)).toBe(true);
    expect(near(tapped.down, MB, RATE)).toBe(true);
    // Time passes and the chart moves on: the same moment is still read, now longer ago.
    await later(app, 10_000);
    expect(near(reading(app)!.ago, tapped.ago + 10, 1)).toBe(true);
    // Another tap elsewhere moves it; one on it puts it away.
    await app.touch([finger(1, { down: 0.4 }, "up")]);
    expect(near(reading(app)!.ago, 36, 1)).toBe(true);
    await app.touch([finger(1, { down: 0.4 }, "up")]);
    expect(reading(app)).toBeNull();
    await app.touch([finger(1, { down: 0.4 }, "up")]);
    expect(reading(app)).not.toBeNull();
    await app.press("id:wave-range-5m");
    await app.waitUntil(() => app.accessibility("id:wave-range-5m")?.selected === true);
    expect(reading(app)).toBeNull();
  });

  test("a chart that changes size under the finger lets that drag go; a kept reading stays on its moment", async () => {
    const app = await flowing(PHONE, STEADY, 20);
    await app.touch([finger(1, { down: 0.8 }, "up")]);
    const before = reading(app)!;
    await app.setViewport(430, 932);
    expect(app.layout(WAVE)!.width).toBeGreaterThan(358);
    expect(Math.abs(reading(app)!.ago - before.ago)).toBeLessThanOrEqual(1);
    await app.touch([finger(1, { down: 0.9 }, { to: 0.7 }, { to: 0.6 })]);
    expect(selection(app)).not.toBeNull();
    await app.setViewport(390, 844);
    expect(selection(app)).toBeNull();
    await app.touch([finger(1, "up")]);
    expect(selection(app)).toBeNull();
  });
});

describe("the mouse on the desktop", () => {
  test("hover reads the moment under the pointer", async () => {
    const app = await flowing(DESKTOP, STEADY, 20);
    await app.hover(WAVE);
    const mid = reading(app)!;
    expect(near(mid.down, MB, RATE)).toBe(true);
    expect(near(mid.ago, 30, 1)).toBe(true);
  });

  test("a drag selects a span live and holds the chart still; the span stays after, and a click clears it", async () => {
    const app = await flowing(DESKTOP, STEADY, 20);
    await app.dragAndHold(WAVE, { x: -60 });
    // From the middle (30 s ago) 60 points to the left: about 9 s, read while the button is still down.
    const span = selection(app);
    expect(span).toMatch(/^已选 [89] 秒 · ↓ [6-9]\.\d+ MB · ↑ 0 B$/);
    const ago = reading(app)!.ago;
    expect(near(ago, 39, 1)).toBe(true);
    await later(app, 4000);
    expect(selection(app)).toBe(span);
    expect(reading(app)!.ago).toBe(ago);
    await app.drop();
    expect(selection(app)).toBe(span);
    await app.press(WAVE);
    await app.waitFor("id:wave-selection", { state: "gone" });
  });
});

describe("the live head's pulse", () => {
  /** The operations the app sends over `ms` of a held chart at a steady rate: the pulse is what keeps redrawing it. */
  async function work(options: Record<string, unknown>, ms: number): Promise<number> {
    const app = await flowing({ ...PHONE, ...options }, STEADY, 8);
    const before = app.workCounts().ops;
    await later(app, ms);
    return app.workCounts().ops - before;
  }

  test("the halo pulses by default, and rests when the system asks for less motion", async () => {
    const pulsing = await work({ reducedMotion: false }, 3200);
    const resting = await work({ reducedMotion: true }, 3200);
    expect(pulsing).toBeGreaterThan(resting);
  });
});

describe("the keyboard", () => {
  // Hardware keys do not reach a view's `onKeyDown` in `nsh test` (`app.keyboard.press` is for shortcuts, menus and
  // inputs), so the arrow keys' stepping is read here where it is worked out.
  const points = [0, 2, 4, 6, 8].map((n) => ({ at: 10_000 + n * 1000, down: n, up: 0 }));

  test("an arrow key steps from the moment read, or from the newest sample, one sample at a time", () => {
    expect(stepFrom([], 0, null, -1)).toBeNull();
    expect(stepFrom(points, 0, null, -1)).toEqual({ current: 4, next: 3 });
    expect(stepFrom(points, 0, null, 1)).toEqual({ current: 4, next: 4 });
    expect(stepFrom(points, 0, 14_000, -1)).toEqual({ current: 2, next: 1 });
    expect(stepFrom(points, 0, 14_900, 1)).toEqual({ current: 2, next: 3 });
  });

  test("it never steps onto the sample before the window, which only lets the line in from the edge", () => {
    expect(stepFrom(points, 11_000, 12_000, -1)).toEqual({ current: 1, next: 1 });
    expect(stepFrom(points, 11_000, 14_000, -5)).toEqual({ current: 2, next: 1 });
  });
  test("each key is one command: arrows by a sample, Page keys by ten, Home and End to the window's ends, Shift to extend, Escape to clear", () => {
    expect(keyCommand("ArrowLeft", false)).toEqual({ kind: "step", by: -1, extend: false });
    expect(keyCommand("ArrowRight", true)).toEqual({ kind: "step", by: 1, extend: true });
    expect(keyCommand("PageUp", false)).toEqual({ kind: "step", by: -10, extend: false });
    expect(keyCommand("PageDown", true)).toEqual({ kind: "step", by: 10, extend: true });
    expect(keyCommand("Home", false)).toEqual({ kind: "step", by: Number.NEGATIVE_INFINITY, extend: false });
    expect(keyCommand("End", true)).toEqual({ kind: "step", by: Number.POSITIVE_INFINITY, extend: true });
    expect(keyCommand("Escape", false)).toEqual({ kind: "clear" });
    for (const other of ["a", "Enter", "Tab", "ArrowUp", "ArrowDown", " "]) expect(keyCommand(other, false)).toBeNull();
  });

  test("a step moves the reading, and a Shift step grows the span from where the reading was (or from the newest sample)", () => {
    const many = Array.from({ length: 30 }, (_, n) => ({ at: 100_000 + n * 1000, down: n, up: 0 }));
    // Nothing read: the first step back starts from the newest sample.
    expect(stepReading(many, 100_000, null, null, -1, false)).toEqual({ at: 128_000, span: null });
    expect(stepReading(many, 100_000, null, null, -1, true)).toEqual({ at: 128_000, span: { a: 129_000, b: 128_000 } });
    // From a moment read: one sample, ten, and the ends of the window.
    expect(stepReading(many, 100_000, 120_000, null, 1, false)).toEqual({ at: 121_000, span: null });
    expect(stepReading(many, 100_000, 120_000, null, -10, false)).toEqual({ at: 110_000, span: null });
    expect(stepReading(many, 100_000, 120_000, null, 10, false)).toEqual({ at: 129_000, span: null });
    expect(stepReading(many, 100_000, 120_000, null, Number.NEGATIVE_INFINITY, false)).toEqual({ at: 100_000, span: null });
    expect(stepReading(many, 100_000, 120_000, null, Number.POSITIVE_INFINITY, false)).toEqual({ at: 129_000, span: null });
    // Shift keeps the span's anchor where it was while the end follows the reading.
    expect(stepReading(many, 100_000, 120_000, { a: 115_000, b: 120_000 }, 3, true)).toEqual({ at: 123_000, span: { a: 115_000, b: 123_000 } });
    expect(stepReading(many, 100_000, 120_000, null, Number.NEGATIVE_INFINITY, true)).toEqual({ at: 100_000, span: { a: 120_000, b: 100_000 } });
    // A window with nothing in it reads nothing, and the chart's lower edge holds: no key goes before it.
    expect(stepReading([], 0, null, null, 1, false)).toBeNull();
    expect(stepReading(many, 105_000, 106_000, null, -10, false)).toEqual({ at: 105_000, span: null });
  });

  test("a screen reader meets the chart as an adjustable element with the moment read as its value", async () => {
    const app = await flowingByPolls(PHONE, MB, 20);
    const node = () => app.accessibility(WAVE)!;
    expect(node().role).toBe("adjustable");
    expect(node().label).toBe("1 分钟速率，下载峰值 1.00 MB/s，上传峰值 0 B/s");
    expect(node().value ?? "").toBe("");
    await app.touch([finger(1, { down: 0.5 }, "up")]);
    await app.waitFor("id:wave-tip");
    const r = reading(app)!;
    expect(node().value).toMatch(/^\d+ 秒前, ↓ 1\.00 MB\/s, ↑ 0 B\/s$/);
    expect(near(r.ago, 30, 1)).toBe(true);
  });
});

describe("the chips over the chart follow the card", () => {
  test("the phone's reading is a light chip on the light card and a dark one on the dark card", async () => {
    const seen: Record<string, { fill: string | null | undefined; ink: string }> = {};
    for (const colorScheme of ["light", "dark"] as const) {
      const app = await flowing({ ...PHONE, colorScheme }, STEP, 30);
      await app.touch([finger(1, { down: 0.9 }, { to: 0.85 })]);
      await app.waitFor("id:wave-tip");
      const down = app.texts().find((t) => t.startsWith("↓ ") && t.endsWith("/s"))!;
      seen[colorScheme] = { fill: app.viewStyle("id:wave-tip")?.backgroundColor, ink: app.spanStyle(`text:${down}`).color };
      await app.waitFor("id:wave-selection");
      expect(app.spanStyle("text:" + selection(app)!).color).not.toBe(seen[colorScheme].ink);
    }
    expect(seen.light.fill?.toLowerCase().startsWith("#fbfaf8")).toBe(true);
    expect(seen.dark.fill?.toLowerCase().startsWith("#1c1c1e")).toBe(true);
    // The numbers keep their ember on both: deep on the white, light on the dark.
    expect(seen.light.ink.toLowerCase()).toBe("#c73f0bff");
    expect(seen.dark.ink.toLowerCase()).toBe("#ffc25eff");
  });
});

describe("the desktop's chips follow the window's glass", () => {
  test("the reading is paper in the appearance shown and turns over live with the system, its numbers in the ember of that appearance", async () => {
    const seen = async (colorScheme: "light" | "dark", app?: App) => {
      app ??= await flowing({ ...DESKTOP, colorScheme }, STEP, 30);
      await app.hover(WAVE);
      await app.waitFor("id:wave-tip");
      const down = app.texts().find((t) => t.startsWith("↓ ") && t.endsWith("/s"))!;
      return { app, fill: app.viewStyle("id:wave-tip")?.backgroundColor?.toLowerCase(), down: app.spanStyle(`text:${down}`).color.toLowerCase() };
    };
    const light = await seen("light");
    expect(light.fill?.startsWith("#fbfaf8")).toBe(true);
    expect(light.down).toBe("#c73f0bff");
    // The same window, the system turns dark: the chip is the dark paper and its numbers the light ember, with no touch.
    const before = light.app.workCounts().ops;
    await light.app.setColorScheme("dark");
    await light.app.waitUntil(() => light.app.viewStyle("id:wave-tip")?.backgroundColor?.toLowerCase().startsWith("#1c1c1e") === true);
    expect(light.app.workCounts().ops).toBeGreaterThan(before);
    expect((await seen("dark", light.app)).down).toBe("#ffc25eff");
    await light.app.setColorScheme("light");
    await light.app.waitUntil(() => light.app.viewStyle("id:wave-tip")?.backgroundColor?.toLowerCase().startsWith("#fbfaf8") === true);
    // And a window opened dark starts dark.
    const dark = await seen("dark");
    expect(dark.fill?.startsWith("#1c1c1e")).toBe(true);
    expect(dark.down).toBe("#ffc25eff");
  });
});

describe("the chart's colors come from the theme", () => {
  test("the lines, the axis and the chips are the glass and paper families' tokens, not colors of their own", () => {
    for (const light of [false, true]) {
      const ink = inkFor(light);
      const glass = (light ? fixed.glassLight : fixed.glassDark)();
      const sheet = (light ? fixed.paperLight : fixed.paperDark)();
      expect(ink.axis).toBe(glass.muted);
      expect(ink.scale).toBe(glass.muted);
      expect(ink.chip.fill).toBe(sheet.surface);
      expect(ink.chip.line).toBe(sheet.line);
      expect(ink.chip.ink).toBe(sheet.ink);
      expect(ink.chip.muted).toBe(sheet.muted);
    }
    // Every color of both tables is a color a canvas can take.
    for (const light of [false, true]) {
      const flat = Object.values(inkFor(light)).flatMap((v) => (typeof v === "string" ? [v] : Array.isArray(v) ? v : Object.values(v)));
      for (const color of flat) expect(color).toMatch(/^(#[0-9a-f]{6}([0-9a-f]{2})?|rgba?\([\d.,\s]+\))$/i);
    }
  });

  test("the axis and scale text read at 4.5:1 on the card they are drawn on, and the chips' text on the chip: both appearances, and the desktop's glass over its backdrops", () => {
    const channels = (c: string) => (c.startsWith("#") ? [...[1, 3, 5].map((i) => parseInt(c.slice(i, i + 2), 16)), c.length > 7 ? parseInt(c.slice(7, 9), 16) / 255 : 1] : c.match(/[\d.]+/g)!.map(Number));
    const lin = (v: number) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4);
    const lum = (rgb: number[]) => 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
    /** `layer` (any color form, with its opacity) laid over the opaque `base`. */
    const over = (layer: string, base: number[]) => {
      const [r, g, b, a = 1] = channels(layer);
      return [r, g, b].map((v, i) => v * a + base[i] * (1 - a));
    };
    /** The ratio of `ink` over `ground`, each a stack of layers laid from an opaque bottom one. */
    const ratio = (ink: string, ...ground: string[]) => {
      let base = channels(ground[0]).slice(0, 3);
      for (const layer of ground.slice(1)) base = over(layer, base);
      const fg = over(ink, base);
      return (Math.max(lum(fg), lum(base)) + 0.05) / (Math.min(lum(fg), lum(base)) + 0.05);
    };
    for (const scheme of ["light", "dark"] as const) {
      const ink = inkFor(scheme === "light");
      const card = value(scheme, "live-card");
      expect(ratio(ink.axis, card)).toBeGreaterThanOrEqual(4.5);
      expect(ratio(ink.scale, card)).toBeGreaterThanOrEqual(4.5);
      // What the chip writes, on the chip's own fill over the card behind it.
      for (const text of [ink.chip.ink, ink.chip.muted, ink.chip.down, ink.chip.up]) expect(ratio(text, card, ink.chip.fill)).toBeGreaterThanOrEqual(4.5);
    }
    // The desktop's glass follows the system, so the chart is drawn for the appearance shown: the axis, the scale and the
    // reading's text are read over what the window's material leaves under the glass (a dark ground in the dark, a
    // light one in the light: from the darkest to the brightest it has), the chip over the glass, the text over the chip.
    const GROUNDS = {
      dark: ["#000000", "#1C1C1E", "#3A3A3C", "#48484A"],
      light: ["#FFFFFF", "#F2F2F7", "#E5E5EA", "#D1D1D6"],
    } as const;
    for (const scheme of ["light", "dark"] as const) {
      const ink = inkFor(scheme === "light");
      const glass = (scheme === "light" ? fixed.glassLight : fixed.glassDark)().surface;
      for (const ground of GROUNDS[scheme]) {
        expect(ratio(ink.axis, ground, glass)).toBeGreaterThanOrEqual(4.5);
        expect(ratio(ink.scale, ground, glass)).toBeGreaterThanOrEqual(4.5);
        for (const text of [ink.chip.ink, ink.chip.muted, ink.chip.down, ink.chip.up]) expect(ratio(text, ground, glass, ink.chip.fill)).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  test("a change of the system's appearance draws the canvases again and turns the chips over, with no touch", async () => {
    const app = await flowing({ ...PHONE, colorScheme: "light" }, STEADY, 20);
    await app.touch([finger(1, { down: 0.8 }, "up")]);
    await app.waitFor("id:wave-tip");
    expect(app.viewStyle("id:wave-tip")?.backgroundColor?.toLowerCase().startsWith("#fbfaf8")).toBe(true);
    const before = app.workCounts().ops;
    await app.setColorScheme("dark");
    await app.waitUntil(() => app.viewStyle("id:wave-tip")?.backgroundColor?.toLowerCase().startsWith("#1c1c1e") === true);
    expect(app.workCounts().ops).toBeGreaterThan(before);
    await app.setColorScheme("light");
    await app.waitUntil(() => app.viewStyle("id:wave-tip")?.backgroundColor?.toLowerCase().startsWith("#fbfaf8") === true);
  });
});

describe("the page's scrolling and the chart share a finger", () => {
  // A window short enough that the overview scrolls, so the chart can be dragged over the page it sits on. These drag with
  // the platform's own pan and scroll (`app.drag`), not the raw touches of `app.touch`: what a person's finger does.
  const SHORT = { ...PHONE, height: 400 } as const;
  const page = (app: App) => app.layout("id:live-card")!.y;

  test("a finger that goes up or down on the chart scrolls the page, and reads nothing", async () => {
    const app = await flowing(SHORT, STEADY, 20);
    const top = page(app);
    await app.drag(WAVE, { y: -80 });
    expect(page(app)).toBeLessThan(top - 40);
    expect(reading(app)).toBeNull();
    expect(selection(app)).toBeNull();
    // And back down again: the chart does not take the touch from the page in either vertical direction.
    const scrolled = page(app);
    await app.drag(WAVE, { y: 60 });
    expect(page(app)).toBeGreaterThan(scrolled + 30);
    expect(selection(app)).toBeNull();
  });

  test("a finger that goes sideways on the chart scrubs a span and leaves the page where it was", async () => {
    const app = await flowing(SHORT, STEADY, 20);
    const top = page(app);
    await app.drag(WAVE, { x: -120 });
    expect(page(app)).toBe(top);
    expect(selection(app)).toMatch(/^已选 \d+ 秒/);
    // Leftward and rightward are the same rule, and a rightward one selects too.
    await app.press("id:wave-selection-clear");
    await app.waitFor("id:wave-selection", { state: "gone" });
    await app.drag(WAVE, { x: 80 });
    expect(page(app)).toBe(top);
    expect(selection(app)).not.toBeNull();
  });

  test("the rule is the platform's on a phone and the same rule in the touches for a finger the platform's pan was not given", async () => {
    // A finger is the chart's once it has gone as far sideways as a drag's slop and farther sideways than up or down.
    expect(sideways(4, 0)).toBe(true);
    expect(sideways(-4, 3)).toBe(true);
    expect(sideways(3, 0)).toBe(false);
    expect(sideways(10, 10)).toBe(false);
    expect(sideways(0, 40)).toBe(false);
    expect(sideways(-12, 40)).toBe(false);
    // A raw finger (no platform pan under it) that wanders mostly upward and then sideways inside the same stroke follows the rule too.
    const app = await flowing(PHONE, STEADY, 20);
    await app.touch([{ id: 1, actions: [{ type: "down", target: WAVE, position: { x: 200, y: 60 } }, { type: "move", position: { x: 204, y: 90 } }, { type: "move", position: { x: 206, y: 120 } }, { type: "up" }] }]);
    expect(selection(app)).toBeNull();
    await app.touch([{ id: 1, actions: [{ type: "down", target: WAVE, position: { x: 200, y: 60 } }, { type: "move", position: { x: 190, y: 62 } }, { type: "move", position: { x: 150, y: 64 } }, { type: "up" }] }]);
    expect(selection(app)).toMatch(/^已选 \d+ 秒/);
  });
});
