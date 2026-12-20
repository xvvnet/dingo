// `nsh test` for what a tunnel session owns in telemetry: waveform, peak and rate start over with
// each new session (`connectedAt`), while the hour history stays. Nothing touches the network or the VPN.

import { beforeEach, describe, expect, test } from "nsh/test";
import { hourly, rateFrameDue, rateUnit, rates, record, resetTelemetry, series } from "./src/telemetry";

const T0 = Date.UTC(2026, 2, 18, 10, 0, 0);

const sample = (uploaded: number, downloaded: number, extra: Partial<Parameters<typeof record>[0]> = {}) => ({
  account: "me@example.com",
  state: "connected",
  uploaded,
  downloaded,
  connectedAt: T0,
  ...extra,
});

describe("a tunnel session", () => {
  beforeEach(() => resetTelemetry());

  test("polls of the same session keep its waveform and peak", () => {
    record(sample(0, 0), T0);
    record(sample(2000, 10000), T0 + 2000);
    record(sample(2000, 12000), T0 + 4000);
    expect(series().map((p) => p.down)).toEqual([5000, 1000]);
    expect(rates(T0 + 4000).peak).toBe(5000);
  });

  test("the last waveform stays after the tunnel stops, with no rate", () => {
    record(sample(0, 0), T0);
    record(sample(2000, 10000), T0 + 2000);
    record(sample(0, 0, { state: "disconnected", connectedAt: null }), T0 + 4000);
    record(sample(0, 0, { state: "disconnected", connectedAt: null }), T0 + 6000);
    expect(series()).toEqual([{ at: T0 + 2000, up: 1000, down: 5000 }]);
    expect(rates(T0 + 6000)).toEqual({ up: 0, down: 0, peak: 5000 });
  });

  test("a new session starts the waveform, peak and rate over and keeps the hours", () => {
    record(sample(0, 0), T0);
    record(sample(2000, 10000), T0 + 2000);
    record(sample(0, 0, { state: "disconnected", connectedAt: null }), T0 + 4000);
    const before = [{ at: T0, uploaded: 2000, downloaded: 10000 }];
    expect(hourly()).toEqual(before);

    const next = T0 + 10000;
    record(sample(300, 600, { connectedAt: next }), next + 1000);
    expect(series()).toEqual([]);
    expect(rates(next + 1000)).toEqual({ up: 0, down: 0, peak: 0 });
    expect(hourly()).toEqual(before);

    record(sample(500, 1600, { connectedAt: next }), next + 3000);
    expect(series()).toEqual([{ at: next + 3000, up: 100, down: 500 }]);
    expect(rates(next + 5000).up).toBeGreaterThan(70);
    expect(rates(next + 5000).down).toBeGreaterThan(350);
    expect(rates(next + 7000).peak).toBe(500);
  });

  test("a new session replaces a still running one that was never seen to stop", () => {
    record(sample(0, 0), T0);
    record(sample(2000, 10000), T0 + 2000);
    record(sample(10, 10, { connectedAt: T0 + 5000 }), T0 + 6000);
    expect(series()).toEqual([]);
    expect(rates(T0 + 6000).peak).toBe(0);
  });

  test("another account still clears everything", () => {
    record(sample(0, 0), T0);
    record(sample(2000, 10000), T0 + 2000);
    record({ ...sample(0, 0), account: "other@example.com" }, T0 + 4000);
    expect(series()).toEqual([]);
    expect(hourly()).toEqual([]);
  });

  test("a burst changes the display smoothly while the waveform stays raw", () => {
    record(sample(0, 0), T0);
    record(sample(0, 10000), T0 + 2000);

    expect(series()).toEqual([{ at: T0 + 2000, up: 0, down: 5000 }]);
    expect(rates(T0 + 2000).down).toBe(0);
    expect(rates(T0 + 3000).down).toBeGreaterThan(2000);
    expect(rates(T0 + 3000).down).toBeLessThan(3500);
    expect(rates(T0 + 4000).down).toBeGreaterThan(3500);
    expect(rates(T0 + 4000).down).toBeLessThan(4500);

    record(sample(0, 10000), T0 + 4000);
    expect(series().map((p) => p.down)).toEqual([5000, 0]);
    expect(rates(T0 + 5000).down).toBeGreaterThan(0);
    expect(rates(T0 + 5000).down).toBeLessThan(2000);
    expect(rates(T0 + 6000).down).toBeGreaterThan(0);
    expect(rates(T0 + 6000).down).toBeLessThan(rates(T0 + 5000).down);
    expect(rates(T0 + 6000).peak).toBe(5000);
  });

  test("stable traffic settles on the measured rate", () => {
    record(sample(0, 0), T0);
    record(sample(0, 10000), T0 + 2000);
    expect(rates(T0 + 3000).down).toBeGreaterThan(2000);
    expect(rates(T0 + 3000).down).toBeLessThan(3500);

    record(sample(0, 20000), T0 + 4000);
    expect(rates(T0 + 4000).down).toBeGreaterThan(3500);
    expect(rates(T0 + 4000).down).toBeLessThan(4500);

    record(sample(0, 30000), T0 + 6000);

    expect(series().map((p) => p.down)).toEqual([5000, 5000, 5000]);
    expect(rates(T0 + 8000).down).toBeGreaterThan(4900);
  });

  test("stopping drops the display rate quickly without adding a waveform point", () => {
    record(sample(0, 0), T0);
    record(sample(0, 10000), T0 + 2000);
    record(sample(0, 10000, { state: "disconnected", connectedAt: null }), T0 + 4000);

    expect(series()).toEqual([{ at: T0 + 2000, up: 0, down: 5000 }]);
    expect(rates(T0 + 4000).down).toBeGreaterThan(3500);
    expect(rates(T0 + 4000).down).toBeLessThan(4500);
    expect(rates(T0 + 4175).down).toBeGreaterThan(0);
    expect(rates(T0 + 4175).down).toBeLessThan(3000);
    expect(rates(T0 + 4400).down).toBe(0);
  });

  test("a missing live poll does not keep a stale rate forever", () => {
    record(sample(0, 0), T0);
    record(sample(0, 10000), T0 + 2000);

    expect(rates(T0 + 4600).down).toBeGreaterThan(0);
    expect(rates(T0 + 4600).down).toBeLessThan(5000);
    expect(rates(T0 + 4950).down).toBe(0);
  });

  test("display smoothing does not change cumulative byte totals", () => {
    record(sample(0, 0), T0);
    record(sample(2000, 10000), T0 + 2000);
    const before = hourly();

    expect(rates(T0 + 2500).down).toBeGreaterThan(0);
    expect(rates(T0 + 2500).down).toBeLessThan(2500);
    expect(rates(T0 + 3000).down).toBeGreaterThan(rates(T0 + 2500).down);
    expect(hourly()).toEqual(before);

    record(sample(2000, 10000), T0 + 4000);
    expect(hourly()).toEqual(before);
    expect(series().map((p) => p.down)).toEqual([5000, 0]);
  });

  test("one raw spike stays visible in the waveform without moving the stable target", () => {
    record(sample(0, 0), T0);
    for (let i = 1; i <= 4; i += 1) record(sample(0, i * 10000), T0 + i * 2000);
    record(sample(0, 90000), T0 + 10000);

    expect(series().map((p) => p.down)).toEqual([5000, 5000, 5000, 5000, 25000]);
    expect(rates(T0 + 10000).down).toBeGreaterThan(4900);
    expect(rates(T0 + 10000).peak).toBe(25000);
  });

  test("continuous high throughput becomes the stable target after enough intervals", () => {
    record(sample(0, 0), T0);
    for (let i = 1; i <= 4; i += 1) record(sample(0, i * 10000), T0 + i * 2000);

    record(sample(0, 80000), T0 + 10000);
    record(sample(0, 120000), T0 + 12000);
    expect(rates(T0 + 12000).down).toBeLessThan(10000);
    record(sample(0, 160000), T0 + 14000);
    expect(rates(T0 + 14000).down).toBeGreaterThanOrEqual(4900);
    expect(rates(T0 + 16000).down).toBeGreaterThan(15000);
  });

  test("rate units hold their unit through a boundary and switch after hysteresis", () => {
    let unit = rateUnit(1.05 * 1024 * 1024);
    expect(unit).toBe("MB/s");
    unit = rateUnit(0.95 * 1024 * 1024, unit);
    expect(unit).toBe("MB/s");
    unit = rateUnit(0.85 * 1024 * 1024, unit);
    expect(unit).toBe("KB/s");
    unit = rateUnit(1.02 * 1024 * 1024, unit);
    expect(unit).toBe("KB/s");
    expect(rateUnit(1.06 * 1024 * 1024, unit)).toBe("MB/s");
  });

  test("visual rate updates are capped while moving", () => {
    expect(rateFrameDue(null, T0)).toBe(true);
    expect(rateFrameDue(T0, T0 + 49)).toBe(false);
    expect(rateFrameDue(T0, T0 + 50)).toBe(true);
  });
});
