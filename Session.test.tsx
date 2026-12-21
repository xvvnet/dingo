// `nsh test` for what a tunnel session owns in telemetry: waveform, peak and rate start over with
// each new session (`connectedAt`), while the hour history stays. Nothing touches the network or the VPN.

import { beforeEach, describe, expect, test } from "nsh/test";
import { activeTcp, hourly, measuredRates, partial, rateUnit, rates, record, recordTraffic, resetTelemetry, resetTrafficBaseline, series } from "./src/telemetry";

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

  test("the first high reading and the first fall each finish within 150 ms", () => {
    record(sample(0, 0), T0);
    for (let i = 1; i <= 4; i++) record(sample(0, i * 10000), T0 + i * 2000);
    record(sample(0, 90000), T0 + 10000);
    expect(rates(T0 + 10000).down).toBe(5000);
    expect(measuredRates().down).toBe(25000);
    expect(rates(T0 + 10050).down).toBeGreaterThan(15000);
    expect(rates(T0 + 10150).down).toBe(25000);
    record(sample(0, 100000), T0 + 12000);
    expect(rates(T0 + 12050).down).toBeLessThan(15000);
    expect(rates(T0 + 12150).down).toBe(5000);
    expect(rates(T0 + 12150).peak).toBe(25000);
    expect(series().map((p) => p.down)).toEqual([5000, 5000, 5000, 5000, 25000, 5000]);
  });

  test("disconnecting between samples clears the display immediately and keeps the waveform", () => {
    record(sample(0, 0), T0);
    record(sample(0, 10000), T0 + 2000);
    record(sample(0, 0, { state: "disconnected", connectedAt: null }), T0 + 2080);
    expect(series()).toHaveLength(1);
    expect(rates(T0 + 2080)).toEqual({ up: 0, down: 0, peak: 5000 });
    expect(measuredRates().down).toBe(0);
  });

  test("a stable rate stays exact until readings expire", () => {
    record(sample(0, 0), T0);
    record(sample(0, 10000), T0 + 2000);
    record(sample(0, 20000), T0 + 4000);
    expect(rates(T0 + 4000).down).toBe(5000);
    expect(rates(T0 + 6500).down).toBe(5000);
    expect(rates(T0 + 6600).down).toBe(0);
  });

  const traffic = (sampledAt: number, downloaded: number) => ({
    connectedAt: T0, sessionEpoch: 7, uploaded: 0, downloaded, sampledAt,
  });

  test("native intervals drive the wave despite IPC jitter and full polls only account once", () => {
    const extra = { epoch: 7, activeTcp: 4, partial: true };
    record(sample(0, 0, extra), T0);
    recordTraffic(traffic(0, 0), T0 + 25);
    recordTraffic(traffic(500, 2500), T0 + 720);
    recordTraffic(traffic(1000, 12500), T0 + 1010);
    expect(series().map((p) => p.down)).toEqual([5000, 20000]);
    expect(rates(T0 + 1160).down).toBe(20000);
    expect(hourly()).toEqual([]);
    expect(activeTcp()).toBe(4);
    expect(partial()).toBe(true);
    record(sample(0, 15000, extra), T0 + 2000);
    expect(series()).toHaveLength(2);
    expect(hourly()).toEqual([{ at: T0, uploaded: 0, downloaded: 15000 }]);
    recordTraffic(traffic(2000, 15000), T0 + 2010);
    expect(measuredRates().down).toBe(2500);
    expect(hourly()[0].downloaded).toBe(15000);
    record(sample(0, 17000, extra), T0 + 4000);
    expect(measuredRates().down).toBe(1000);
  });

  test("returning from a missed read or a pause starts with fresh counters", () => {
    const extra = { epoch: 7 };
    record(sample(0, 0, extra), T0);
    recordTraffic(traffic(0, 0), T0);
    recordTraffic(traffic(500, 500), T0 + 500);
    record(sample(0, 4000, extra), T0 + 2000);
    expect(measuredRates().down).toBe(2000);
    recordTraffic(traffic(2010, 4000), T0 + 2010);
    expect(series()).toHaveLength(2);
    recordTraffic(traffic(2510, 5500), T0 + 2510);
    resetTrafficBaseline();
    recordTraffic(traffic(3500, 20000), T0 + 3500);
    recordTraffic(traffic(4000, 20500), T0 + 4000);
    expect(series().map((p) => p.down)).toEqual([1000, 2000, 3000, 1000]);
    record(sample(0, 100000, extra), T0 + 60000);
    expect(series()).toHaveLength(4);
    expect(hourly()[0].downloaded).toBe(100000);
  });

  test("stale replies, reordered samples and counter resets cannot create a spike", () => {
    record(sample(0, 0, { epoch: 7 }), T0);
    recordTraffic(traffic(500, 500), T0);
    recordTraffic({ ...traffic(1000, 50000), connectedAt: T0 - 1 }, T0 + 500);
    recordTraffic({ ...traffic(1000, 50000), sessionEpoch: 6 }, T0 + 500);
    recordTraffic(traffic(499, 50000), T0 + 500);
    recordTraffic(traffic(1000, 1000), T0 + 500);
    recordTraffic(traffic(1500, 0), T0 + 1000);
    recordTraffic(traffic(2000, 500), T0 + 1500);
    expect(series().map((p) => p.down)).toEqual([1000, 1000]);
    record(sample(0, 0, { connectedAt: T0 + 2000, epoch: 7 }), T0 + 2000);
    recordTraffic(traffic(2500, 50000), T0 + 2100);
    expect(series()).toEqual([]);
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

  test("live units follow samples through a boundary, independently of animation", () => {
    const mib = 1024 * 1024;
    record(sample(0, 0), T0);
    record(sample(0, mib), T0 + 1000);
    expect(measuredRates().downUnit).toBe("MB/s");
    record(sample(0, 1.95 * mib), T0 + 2000);
    expect(measuredRates().downUnit).toBe("MB/s");
    record(sample(0, 2.8 * mib), T0 + 3000);
    expect(measuredRates().downUnit).toBe("KB/s");
  });
});
