import { describe, expect, it } from "vitest";
import {
  DAY,
  HOUR,
  MIN,
  ago,
  bucketName,
  bytesParts,
  distinct,
  dur,
  formatBytes,
  formatRate,
  latencyText,
  networkText,
  qs,
  revText,
  shortId,
} from "./format";
import { t } from "./i18n";
import {
  compareLiveDevices,
  compareLiveFlows,
  flowKey,
  matchesLiveDevice,
  matchesLiveFlow,
} from "./liveLogic";
import {
  buildSeries,
  isLiveRange,
  parseRangeParams,
  pickBucket,
  plainWindow,
  rangeToParams,
  validateCustomRange,
  windowOf,
} from "./timeRange";
import { readLive, type LiveDevice, type LiveFlowWithDevice, type StatsResponse } from "./types";

describe("traffic format & i18n helpers", () => {
  it("formats bytes and rates with expected precision", () => {
    expect(bytesParts(0)).toEqual(["0", "B"]);
    expect(bytesParts(512)).toEqual(["512", "B"]);
    expect(bytesParts(1536)).toEqual(["1.50", "KB"]);
    expect(bytesParts(15 * 1024)).toEqual(["15.0", "KB"]);
    expect(bytesParts(250 * 1024)).toEqual(["250", "KB"]);
    expect(formatBytes(1024 * 1024)).toBe("1.00 MB");
    expect(formatRate(2048)).toBe("2.00 KB/s");
  });

  it("formats durations, relative times, bucket names, and query strings in zh/en", () => {
    expect(dur(400, "zh")).toBe("<1 秒");
    expect(dur(400, "en")).toBe("<1 s");
    expect(dur(45_000, "en")).toBe("45 s");
    expect(dur(125_000, "zh")).toBe("2 分 5 秒");
    expect(dur(3_900_000, "en")).toBe("1 h 5 m");

    const now = 1_700_000_000_000;
    expect(ago(null, "en", now)).toBe("Never");
    expect(ago(now - 10_000, "zh", now)).toBe("刚刚");
    expect(ago(now - 5 * MIN, "en", now)).toBe("5 min ago");
    expect(ago(now - 2 * HOUR, "zh", now)).toBe("2 小时前");
    expect(ago(now - DAY, "en", now)).toBe("1 day ago");
    expect(ago(now - 3 * DAY, "en", now)).toBe("3 days ago");

    expect(bucketName(30_000, "en")).toBe("30 s");
    expect(bucketName(5 * MIN, "zh")).toBe("5 分钟");
    expect(bucketName(2 * HOUR, "en")).toBe("2 hr");
    expect(bucketName(DAY, "zh")).toBe("1 天");

    expect(qs({ from: 100, email: "a@b.com", empty: "", undef: undefined, nul: null })).toBe(
      "?from=100&email=a%40b.com",
    );
    expect(qs({ a: "" })).toBe("");
    expect(shortId("abcdef1234567890")).toBe("abcdef12");
    expect(shortId("short")).toBe("short");
    expect(revText(3, 5, "en")).toBe("3 → 5");
    expect(revText(5, 5, "en")).toBe("5");
    expect(latencyText(null, "en")).toBe("—");
    expect(latencyText(42.6, "en")).toBe("43 ms");
    expect(networkText("tcp")).toBe("TCP");
    expect(networkText("quic")).toBe("");
    expect(distinct(["b", "", "a", "b"])).toEqual(["a", "b"]);
    expect(t("zh", "cx.count", { n: 12 })).toBe("12 条");
    expect(t("en", "cx.count", { n: 12 })).toBe("12 total");
  });
});

describe("traffic timeRange & series aggregation", () => {
  it("picks buckets keeping point count <= 180", () => {
    expect(pickBucket(HOUR)).toBe(30_000);
    expect(pickBucket(DAY)).toBe(10 * MIN);
    expect(pickBucket(7 * DAY)).toBe(HOUR);
    expect(pickBucket(30 * DAY)).toBe(6 * HOUR);
    expect(pickBucket(400 * DAY)).toBe(DAY);
  });

  it("computes windows and clipped bucket rates accurately", () => {
    const now = 1_700_000_000_000;
    expect(isLiveRange({ preset: "1h" })).toBe(true);
    expect(isLiveRange({ preset: "24h" })).toBe(false);
    expect(plainWindow({ preset: "1h" }, now)).toEqual({ from: now - HOUR, to: now + 1 });

    const w = windowOf({ from: 100_000, to: 190_000 });
    expect(w.bucket).toBe(10_000);
    expect(w.gridFrom).toBe(100_000);
    expect(w.gridTo).toBe(190_000);

    const stats: StatsResponse = {
      uploaded: 2000,
      downloaded: 5000,
      reports: 2,
      activeDevices: 1,
      series: [
        { at: 100_000, uploaded: 1000, downloaded: 3000 },
        { at: 105_000, uploaded: 1000, downloaded: 2000 },
      ],
      topUsers: [],
      topRoutes: [],
      topDomains: [],
    };
    const series = buildSeries(stats, w, 200_000);
    expect(series.downB[0]).toBe(5000);
    expect(series.upB[0]).toBe(2000);
    expect(series.down[0]).toBe(500);
    expect(series.up[0]).toBe(200);
    expect(series.downB.length).toBe(9);
  });

  it("validates custom ranges and round-trips navigation params", () => {
    expect(validateCustomRange("bad", "2026-01-01T00:00")).toEqual({ ok: false, errorKey: "rg.invalid" });
    expect(validateCustomRange("2026-01-02T00:00", "2026-01-01T00:00")).toEqual({
      ok: false,
      errorKey: "rg.order",
    });
    expect(validateCustomRange("2024-01-01T00:00", "2026-01-01T00:00")).toEqual({
      ok: false,
      errorKey: "rg.long",
    });
    const ok = validateCustomRange("2026-01-01T00:00", "2026-01-02T00:00");
    expect(ok.ok).toBe(true);

    const presetParams = rangeToParams({ preset: "7d" });
    expect(parseRangeParams(presetParams)).toEqual({ preset: "7d" });

    const customParams = rangeToParams({ from: 1000, to: 5000 });
    expect(parseRangeParams(customParams)).toEqual({ from: 1000, to: 5000 });
    expect(parseRangeParams({ from: "5000", to: "1000" })).toBeNull();
  });
});

describe("live parsing & sorting", () => {
  it("sanitizes /live payloads and drops invalid entries", () => {
    const parsed = readLive({
      devices: [
        null,
        { email: "bad@example.com" }, // missing deviceId
        {
          email: "alice@example.com",
          deviceId: "dev-1",
          online: true,
          lastSeenAt: 1_700_000_000_000,
          revision: 4,
          targetRevision: 5,
          state: "connected",
          applyStatus: "pending",
          uploaded: 100,
          downloaded: -50,
          activeTcp: 3,
          partial: true,
          flows: [
            "invalid",
            {
              id: "f1",
              startedAt: 1_700_000_000_000,
              endedAt: 0,
              domain: "example.com",
              uploaded: 10,
              downloaded: 20,
              rule: "DOMAIN-SUFFIX",
              policy: "Proxy",
              outbound: "JP-01",
              count: 2,
              network: "tcp",
              status: "active",
              latencyMs: 35,
            },
            {
              id: "f2",
              domain: "bad-status.example",
              network: "icmp",
              status: "injected",
              latencyMs: -1,
            },
          ],
        },
      ],
    });

    expect(parsed).toHaveLength(1);
    expect(parsed[0].downloaded).toBe(0);
    expect(parsed[0].apply).toBe("pending");
    expect(parsed[0].flows).toHaveLength(2);
    expect(parsed[0].flows[0].status).toBe("active");
    expect(parsed[0].flows[0].network).toBe("tcp");
    expect(parsed[0].flows[0].latency).toBe(35);
    expect(parsed[0].flows[1].status).toBe("");
    expect(parsed[0].flows[1].network).toBe("");
    expect(parsed[0].flows[1].latency).toBeNull();
  });

  it("sorts devices online-first and flows by newest, traffic, or latency", () => {
    const devA: LiveDevice = {
      email: "b@example.com",
      deviceId: "d1",
      online: false,
      lastSeenAt: 10,
      revision: 1,
      target: 1,
      state: "disconnected",
      apply: "offline",
      uploaded: 0,
      downloaded: 0,
      activeTcp: 0,
      partial: false,
      flows: [],
    };
    const devB: LiveDevice = { ...devA, email: "a@example.com", deviceId: "d2", online: true };
    expect([devA, devB].sort(compareLiveDevices).map((d) => d.deviceId)).toEqual(["d2", "d1"]);

    const makeFlow = (id: string, startedAt: number, bytes: number, latency: number | null): LiveFlowWithDevice => ({
      id,
      startedAt,
      endedAt: 0,
      domain: `${id}.test`,
      uploaded: bytes,
      downloaded: 0,
      rule: "",
      policy: "",
      outbound: "",
      count: 1,
      network: "tcp",
      status: "active",
      latency,
      device: devB,
    });
    const list = [makeFlow("a", 100, 500, null), makeFlow("b", 200, 100, 40), makeFlow("c", 150, 1000, 200)];
    expect([...list].sort((x, y) => compareLiveFlows(x, y, "new")).map((f) => f.id)).toEqual(["b", "c", "a"]);
    expect([...list].sort((x, y) => compareLiveFlows(x, y, "traffic")).map((f) => f.id)).toEqual(["c", "a", "b"]);
    expect([...list].sort((x, y) => compareLiveFlows(x, y, "latency")).map((f) => f.id)).toEqual(["c", "b", "a"]);
    expect(flowKey(list[0])).toBe("f|d2|a");

    expect(matchesLiveDevice(devB, { email: "a@example.com", devStatus: "online", query: "d2" })).toBe(true);
    expect(matchesLiveDevice(devA, { email: "", devStatus: "online", query: "" })).toBe(false);
    expect(
      matchesLiveFlow(list[2], {
        email: "a@example.com",
        selectedDev: "d2",
        flowStatus: "active",
        network: "tcp",
        policy: "",
        outbound: "",
        minLatency: 100,
        query: "c.test",
      }),
    ).toBe(true);
    expect(
      matchesLiveFlow(list[0], {
        email: "",
        selectedDev: "",
        flowStatus: "",
        network: "",
        policy: "",
        outbound: "",
        minLatency: 100,
        query: "",
      }),
    ).toBe(false);
  });
});
