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
  NO_FILTERS,
  displayRoute,
  displayRouteLabel,
  fromLive,
  fromRecord,
  groupOf,
  routeNote,
  matchesFilters,
  mergeRows,
  parsePort,
  rangeIncludesNow,
  parseRouteKey,
  routeKeyOf,
} from "./connLogic";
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
import { FLOW_STATUS_TONE, readDetail, readFlow, readLive, type ConnectionRecord, type LiveDevice, type LiveFlowWithDevice, type StatsResponse } from "./types";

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
      route: [],
      count: 1,
      network: "tcp",
      status: "active",
      latency,
      detail: {},
      device: devB,
    });
    const list = [makeFlow("a", 100, 500, null), makeFlow("b", 200, 100, 40), makeFlow("c", 150, 1000, 200)];
    expect([...list].sort((x, y) => compareLiveFlows(x, y, "new")).map((f) => f.id)).toEqual(["b", "c", "a"]);
    expect([...list].sort((x, y) => compareLiveFlows(x, y, "traffic")).map((f) => f.id)).toEqual(["c", "a", "b"]);
    expect([...list].sort((x, y) => compareLiveFlows(x, y, "latency")).map((f) => f.id)).toEqual(["c", "b", "a"]);
    expect(flowKey(list[0])).toBe("f|a@example.com\nd2|a");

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

describe("connection rows", () => {
  const record = (over: Partial<ConnectionRecord>): ConnectionRecord => ({
    email: "a@example.com",
    deviceId: "d1",
    startedAt: 100,
    endedAt: 200,
    domain: "example.com",
    route: ["HK-01", "Proxy"],
    uploaded: 1,
    downloaded: 2,
    ...over,
  });
  const device = { email: "a@example.com", deviceId: "d1" };
  const flow = (over: Record<string, unknown>) =>
    readFlow({ id: "f1", startedAt: 100, endedAt: 0, domain: "example.com", status: "active", ...over });

  it("keeps only known diagnostics and treats 0 ms as not measured", () => {
    expect(
      readDetail({
        stage: "dial",
        reason: "connectionRefused",
        port: 443,
        appProtocol: "https",
        proxyProtocol: "trojan",
        routeState: "planned",
        group: "Proxy",
        node: "HK-01",
      }),
    ).toMatchObject({ stage: "dial", reason: "connectionRefused", port: 443, routeState: "planned" });
    const bad = readDetail({ stage: "x", reason: "x", port: 0, appProtocol: "ftp", routeState: "x" });
    expect(Object.values(bad).every((v) => v === undefined)).toBe(true);
    expect(readDetail(undefined).port).toBeUndefined();
    expect(flow({ latencyMs: 0 }).latency).toBeNull();
    expect(fromRecord(record({ latencyMs: 0 })).latency).toBeNull();
  });

  it("never turns an old closed status into success and gives each status its own tone", () => {
    expect(fromRecord(record({ status: "closed", detail: { success: true } })).status).toBe("closed");
    expect(fromRecord(record({ status: "success" })).status).toBe("success");
    expect(new Set(Object.values(FLOW_STATUS_TONE)).size).toBe(6);
  });

  it("shows routes group first without touching the raw order", () => {
    const row = fromRecord(record({}));
    expect(displayRoute(row.route)).toEqual(["Proxy", "HK-01"]);
    expect(row.route).toEqual(["HK-01", "Proxy"]);
    expect(displayRouteLabel("HK-01 → Proxy")).toBe("Proxy → HK-01");
    expect(groupOf(row)).toBe("Proxy");
    expect(groupOf(fromRecord(record({ route: ["直连"], policy: "默认" })))).toBe("");
    // Without a chain, `policy` and `outbound` stay in their own fields and no route is made of them.
    const live = fromLive(flow({ rule: "默认", policy: "Proxy", outbound: "HK-01" }), device);
    expect(live).toMatchObject({ route: [], outbound: "HK-01" });
    expect(groupOf(live)).toBe("Proxy");
  });

  it("shows a reported live chain like history, keeping the middle groups", () => {
    const chain = ["HK-01", "HK-Auto", "Proxy"];
    const over = { rule: "r", policy: "Proxy", outbound: "HK-01", route: chain, detail: { group: "Proxy", node: "HK-01" } };
    const live = fromLive(flow(over), device);
    expect(live.route).toEqual(chain);
    expect(displayRoute(live.route)).toEqual(displayRoute(fromRecord(record({ route: chain })).route));
    expect(displayRoute(live.route)).toEqual(["Proxy", "HK-Auto", "HK-01"]);
    expect(groupOf(fromLive(flow({ ...over, detail: {} }), device))).toBe("Proxy");

    const match = (route: string) => matchesFilters(live, { ...NO_FILTERS, route });
    expect(match("hk-auto")).toBe(true);
    expect(match("HK-01 → HK-Auto → Proxy")).toBe(true);
    const found = (query: string, f = flow(over)) =>
      matchesLiveFlow(
        { ...f, device: { ...device } as LiveDevice },
        { email: "", selectedDev: "", flowStatus: "", network: "", policy: "", outbound: "", minLatency: 0, query },
      );
    expect(found("hk-auto")).toBe(true);
    expect(found("proxy → hk-auto → hk-01")).toBe(true);
    expect(found("hk-01 → hk-auto → proxy")).toBe(true);
    // Clients without a chain are still found by group → node.
    expect(found("proxy → hk-01", flow({ ...over, route: undefined }))).toBe(true);

    for (const bad of ["HK-01", ["HK-01", 1], ["HK-01", ""], Array(17).fill("g")]) {
      expect(flow({ route: bad }).route).toEqual([]);
    }
    // An invalid or overlong chain leaves what the dial observed, never `policy` and `outbound`.
    expect(fromLive(flow({ ...over, route: ["HK-01", 1] }), device).route).toEqual(["HK-01", "Proxy"]);
    expect(fromLive(flow({ ...over, route: ["HK-01", 1], detail: {} }), device).route).toEqual([]);
  });

  it("puts active rows first and merges by device and id, preferring the ended record", () => {
    const live = [
      fromLive(flow({ id: "f1" }), device),
      fromLive(flow({ id: "f2", startedAt: 300 }), device),
      fromLive(flow({ id: "f2", startedAt: 300 }), device),
      fromLive(flow({ id: "f3", endedAt: 400, status: "closed" }), device),
      fromLive(flow({ id: "f1" }), { ...device, deviceId: "d2" }),
    ];
    const history = [fromRecord(record({ id: "f1", status: "success" }))];
    const merged = mergeRows(live, history);
    const key = (deviceId: string, id: string) => JSON.stringify([device.email, deviceId, id]);
    expect(merged.keys).toEqual([key("d1", "f2"), key("d2", "f1"), key("d1", "f1")]);
    expect(merged.active).toBe(2);
    expect(merged.byKey.get(key("d1", "f1"))?.status).toBe("success");
  });

  it("never merges two users that share a device id and connection id", () => {
    const other = { ...device, email: "b@example.com" };
    const merged = mergeRows(
      [fromLive(flow({}), device), fromLive(flow({}), other)],
      [fromRecord(record({ id: "f1", status: "failed" }))],
    );
    expect(merged.active).toBe(1);
    expect(merged.keys.map((k) => [merged.byKey.get(k)?.email, merged.byKey.get(k)?.status])).toEqual([
      ["b@example.com", "active"],
      ["a@example.com", "failed"],
    ]);
  });

  it("never merges a row without an id, live or ended", () => {
    const merged = mergeRows([fromLive(flow({ id: "" }), device)], [fromRecord(record({ endedAt: 0 }))]);
    expect(merged.keys).toHaveLength(2);
    expect(merged.active).toBe(1);
  });

  it("narrows live rows to one exact connection", () => {
    const row = fromLive(flow({}), device);
    expect(matchesFilters(row, { ...NO_FILTERS, connectionId: "f1" })).toBe(true);
    expect(matchesFilters(row, { ...NO_FILTERS, connectionId: "f" })).toBe(false);
    expect(matchesFilters(fromLive(flow({ id: "" }), device), { ...NO_FILTERS, connectionId: "f1" })).toBe(false);
  });

  it("keeps every record from before ids existed", () => {
    const same = fromRecord(record({}));
    expect(mergeRows([], [same, same]).keys).toHaveLength(2);
  });

  it("filters live rows the way the server filters history", () => {
    const row = fromLive(
      flow({
        network: "udp",
        rule: "r",
        policy: "Proxy",
        outbound: "HK-01",
        route: ["HK-01", "Proxy"],
        detail: { port: 443, appProtocol: "quic", proxyProtocol: "hysteria2", stage: "relay", reason: "noResponse" },
      }),
      device,
    );
    const match = (over: Partial<typeof NO_FILTERS>) => matchesFilters(row, { ...NO_FILTERS, ...over });
    expect(match({})).toBe(true);
    expect(match({ port: "443", appProtocol: "quic", proxyProtocol: "hysteria2", stage: "relay" })).toBe(true);
    expect(match({ route: "HK-01 → Proxy", domain: "EXAMPLE", network: "udp", status: "active" })).toBe(true);
    expect(match({ route: "Proxy → HK-01" })).toBe(true);
    expect(match({ route: "Proxy → JP-01" })).toBe(false);
    expect(match({ port: "80" })).toBe(false);
    expect(match({ reason: "timeout" })).toBe(false);
    expect(parsePort("65536")).toBeUndefined();
    expect(parsePort("4a")).toBeUndefined();
  });

  it("finds old clients' unended rows under the Active filter", () => {
    const active = { ...NO_FILTERS, status: "active" };
    expect(matchesFilters(fromLive(flow({ status: "" }), device), active)).toBe(true);
    expect(matchesFilters(fromLive(flow({ status: "", endedAt: 400 }), device), active)).toBe(false);
  });

  // The chain and `outbound` name the group's preselection; `detail` says what the dial used.
  const balanced = (detail: object, over: Record<string, unknown> = {}) => ({
    rule: "默认",
    policy: "负载均衡",
    outbound: "香港-02",
    route: ["香港-02", "香港自动", "负载均衡"],
    detail: { group: "负载均衡", ...detail },
    ...over,
  });
  const both = (over: Record<string, unknown>) => [fromRecord(record(over)), fromLive(flow(over), device)];

  it("shows the node that was dialed, not the load-balance preselection", () => {
    for (const row of both(balanced({ routeState: "confirmed", node: "HK 01" }))) {
      expect(displayRoute(row.route)).toEqual(["负载均衡", "HK 01"]);
      expect(row).toMatchObject({ outbound: "HK 01", partial: true });
      expect(routeNote(row)).toBe("partialPath");
      const match = (over: object) => matchesFilters(row, { ...NO_FILTERS, ...over });
      expect(match({ route: "负载均衡 → HK 01" })).toBe(true);
      expect(match({ route: "HK 01>负载均衡" })).toBe(true);
      expect(match({ outbound: "HK 01" })).toBe(true);
      expect(match({ route: "香港-02" })).toBe(false);
      expect(match({ outbound: "香港-02" })).toBe(false);
    }
    const found = (query: string) =>
      matchesLiveFlow(
        { ...flow(balanced({ routeState: "confirmed", node: "HK 01" })), device } as LiveFlowWithDevice,
        { email: "", selectedDev: "", flowStatus: "", network: "", policy: "", outbound: "", minLatency: 0, query },
      );
    expect(found("负载均衡 → hk 01")).toBe(true);
    expect(found("香港-02")).toBe(false);
    expect(found("香港自动")).toBe(false);
  });

  it("keeps every hop when the dial matches the chain", () => {
    for (const row of both(balanced({ routeState: "confirmed", node: "香港-02" }))) {
      expect(displayRoute(row.route)).toEqual(["负载均衡", "香港自动", "香港-02"]);
      expect(routeNote(row)).toBeUndefined();
    }
  });

  it("claims no node for a planned or unresolved choice, or a refused node name", () => {
    for (const [state, note] of [["planned", "planned"], ["unresolved", "unresolved"], ["confirmed", undefined]] as const) {
      for (const row of both(balanced({ routeState: state }))) {
        expect(row).toMatchObject({ route: ["负载均衡"], outbound: "" });
        expect(routeNote(row)).toBe(note);
        expect(matchesFilters(row, { ...NO_FILTERS, outbound: "香港-02" })).toBe(false);
        expect(matchesFilters(row, { ...NO_FILTERS, route: "香港" })).toBe(false);
      }
    }
    const nothing = balanced({ routeState: "planned", group: undefined }, { route: [], outbound: "未知出口" });
    for (const row of both(nothing)) expect(row).toMatchObject({ route: [], outbound: "" });
  });

  it("builds no route from policy and outbound when the chain was dropped", () => {
    const long = Array.from({ length: 17 }, (_, i) => `hop-${i}`);
    expect(fromLive(flow(balanced({ routeState: "planned" }, { route: long })), device).route).toEqual(["负载均衡"]);
    const old = fromLive(flow({ rule: "默认", policy: "Proxy", outbound: "未知出口", route: long }), device);
    expect(old.route).toEqual([]);
  });

  it("keeps a block and its old label, and leaves rows of older clients as reported", () => {
    const blocked = { route: ["REJECT", "广告拦截"], outbound: "拦截", detail: { routeState: "confirmed", stage: "routing", group: "广告拦截" } };
    for (const row of both(blocked)) {
      expect(row).toMatchObject({ route: ["REJECT", "广告拦截"], outbound: "REJECT" });
      expect(matchesFilters(row, { ...NO_FILTERS, outbound: "拦截" })).toBe(true);
    }
    for (const row of both({ route: ["直连"], outbound: "直连", detail: undefined })) {
      expect(row).toMatchObject({ route: ["直连"], outbound: "直连" });
    }
  });

  it("ignores protocol case and accepts every route join the server does", () => {
    const row = fromLive(flow({ route: ["HK-01", "Proxy"], detail: { proxyProtocol: "ss" } }), device);
    expect(matchesFilters(row, { ...NO_FILTERS, proxyProtocol: "SS" })).toBe(true);
    for (const route of ["hk-01 → proxy", "HK-01>Proxy", "HK-01 Proxy"]) {
      expect(matchesFilters(row, { ...NO_FILTERS, route })).toBe(true);
    }
  });

  it("only places active connections in ranges that reach the present", () => {
    expect(rangeIncludesNow({ preset: "1h" }, 1000)).toBe(true);
    expect(rangeIncludesNow({ from: 0, to: 2000 }, 1000)).toBe(true);
    expect(rangeIncludesNow({ from: 0, to: 500 }, 1000)).toBe(false);
    expect(rangeIncludesNow({ from: 1500, to: 2000 }, 1000)).toBe(false);
  });
});

describe("exact route rows", () => {
  it("round-trips the key of every kind of row and refuses anything else", () => {
    for (const [label, unconfirmed] of [["HK 01 → Hong Kong", false], ["Hong Kong", true], ["", false]] as const) {
      expect(parseRouteKey(routeKeyOf(label, unconfirmed))).toEqual([label, unconfirmed]);
    }
    for (const bad of ["", "Hong Kong", "null", "{}", '["a"]', "[1,true]"]) expect(parseRouteKey(bad)).toBeNull();
  });
});
