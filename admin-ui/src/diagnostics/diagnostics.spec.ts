import { afterEach, expect, it, vi } from "vitest";
import { AdminApi } from "../api/client";
import { isTruncation, measuredAt, readLogs, readResults, untested } from "./data";
import { codeLabel, moduleLabel, probeReasonLabel, reasonLabel, resourceLabel, stageLabel } from "./names";
import { DEBUG_MS, deviceRuns, timeoutOf } from "./runs";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const api = () => new AdminApi("test", () => "en", vi.fn());

it("reads logs defensively and keeps extra fields without device IDs", () => {
  const { total, logs } = readLogs({
    total: 2,
    logs: [
      { email: "a@x", deviceId: "d1", at: 5, level: "warn", module: "dns", code: "E1", connectionId: "c1", message: "a\u202eb", ctx: { n: 1 }, device_id: "d1" },
      { level: "info" },
      null,
    ],
  });
  expect(total).toBe(2);
  expect(logs).toHaveLength(2);
  expect(logs[0]).toMatchObject({ level: "warn", connectionId: "c1", extra: [["message", "a b"], ["ctx", '{"n":1}']] });
  expect(logs[1]?.level).toBe("");
});

it("rejects a body without results and drops impossible numbers", () => {
  expect(readResults({ id: "1" })).toBeNull();
  expect(readResults({ results: [{ ok: "yes", latencyMs: -1 }] })).toMatchObject([{ ok: false, latencyMs: null }]);
});

it("runs one test per device at a time and keeps late replies with their device", async () => {
  const replies: Array<(r: Response) => void> = [];
  const fetch = vi.fn((_url: string, _init: RequestInit) => new Promise<Response>((resolve) => replies.push(resolve)));
  vi.stubGlobal("fetch", fetch);
  const client = api();
  const first = deviceRuns(client, "a@x", "d1");
  const pending = first.run("health");
  void deviceRuns(client, "a@x", "d1").run("download");
  const other = deviceRuns(client, "a@x", "d2");
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(other.state().running).toBe("");

  replies[0]!(Response.json({ id: "1", results: [{ node: "n1", ok: true }] }));
  await pending;
  expect(first.state()).toMatchObject({ running: "", nodes: ["n1"], outcome: { kind: "health" } });
  expect(other.state().outcome).toBeNull();
});

it("sends a node only for single-node tests and never without one", async () => {
  const fetch = vi.fn(async (_url: string, _init: RequestInit) => Response.json({ results: [] }));
  vi.stubGlobal("fetch", fetch);
  const runs = deviceRuns(api(), "a@x", "d1");
  await runs.run("node");
  expect(fetch).not.toHaveBeenCalled();
  await runs.run("node", "n1");
  await runs.run("dns", "n1");
  expect(fetch.mock.calls.map((c) => JSON.parse(c[1].body as string))).toEqual([
    { email: "a@x", deviceId: "d1", kind: "node", node: "n1" },
    { email: "a@x", deviceId: "d1", kind: "dns" },
  ]);
});

it("reports a timeout and a server refusal, then allows another run", async () => {
  const timeout = new AbortController();
  vi.spyOn(AbortSignal, "timeout").mockReturnValueOnce(timeout.signal);
  vi.stubGlobal("fetch", (_url: string, init: RequestInit) =>
    new Promise<Response>((_resolve, reject) => init.signal!.addEventListener("abort", () => reject(init.signal!.reason))));
  const runs = deviceRuns(api(), "a@x", "d1");
  const pending = runs.run("current");
  timeout.abort();
  await pending;
  expect(runs.state().outcome?.failure).toEqual({ code: "timeout" });

  vi.stubGlobal("fetch", async () => Response.json({ error: "Device is offline" }, { status: 409 }));
  await runs.run("current");
  expect(runs.state().outcome?.failure).toEqual({ code: "server", message: "Device is offline", apiCode: "", retryAfter: undefined });
  expect(timeoutOf("all")).toBeGreaterThan(timeoutOf("dns"));
});

it("tracks temporary DEBUG from what the server says was delivered", async () => {
  const now = vi.spyOn(Date, "now").mockReturnValue(1000);
  const reply = (body: unknown, status = 200) => vi.stubGlobal("fetch", async () => Response.json(body, { status }));
  const runs = deviceRuns(api(), "a@x", "d1");
  reply({ error: "no" }, 409);
  await runs.setDebug(true);
  expect(runs.state()).toMatchObject({ debugUntil: 0, debugError: "no" });

  reply({ enabled: true, delivered: false, remainingMs: DEBUG_MS * 2 });
  await runs.setDebug(true);
  expect(runs.state()).toMatchObject({ debugUntil: 1000 + DEBUG_MS, debugDelivered: false, debugError: "" });
  // The device reconnects.
  reply({ enabled: true, delivered: true, remainingMs: 60_000 });
  await runs.refreshDebug();
  expect(runs.state()).toMatchObject({ debugUntil: 61_000, debugDelivered: true });
  // It runs out, and stays on show as expired.
  now.mockReturnValue(70_000);
  reply({ enabled: false, delivered: true });
  await runs.refreshDebug();
  expect(runs.state().debugUntil).toBe(61_000);

  reply({ enabled: false, delivered: false });
  await runs.setDebug(false);
  expect(runs.state()).toMatchObject({ debugUntil: 0, debugOffPending: true });
});

it("restores DEBUG after a reload, ignoring replies overtaken by a newer request", async () => {
  vi.spyOn(Date, "now").mockReturnValue(1000);
  const urls: string[] = [];
  const replies: Array<(r: Response) => void> = [];
  vi.stubGlobal("fetch", (url: string) => new Promise<Response>((resolve) => { urls.push(url); replies.push(resolve); }));
  const runs = deviceRuns(api(), "a@x", "d1");
  const query = runs.refreshDebug();
  void runs.refreshDebug();
  expect(urls).toHaveLength(1);
  expect(urls[0]).toContain("/logs/debug?email=a%40x&deviceId=d1");
  const off = runs.setDebug(false);
  replies[1]!(Response.json({ enabled: false, delivered: true }));
  await off;
  replies[0]!(Response.json({ enabled: true, delivered: true, remainingMs: 5000 }));
  await query;
  expect(runs.state()).toMatchObject({ debugKnown: true, debugUntil: 0 });

  const restored = runs.refreshDebug();
  replies[2]!(Response.json({ enabled: true, delivered: true, expiresAt: 31_000 }));
  await restored;
  expect(runs.state()).toMatchObject({ debugUntil: 31_000, debugDelivered: true });

  // Signed out or revoked since: nothing is left open.
  const gone = runs.refreshDebug();
  replies[3]!(Response.json({ error: "Device not found" }, { status: 404 }));
  await gone;
  expect(runs.state()).toMatchObject({ gone: true, debugKnown: false, debugUntil: 0, debugQueryError: "" });
});

it("names known log codes and reasons in both languages and keeps unknown ones", () => {
  expect(codeLabel("connection", "flow_failed", "zh")).toBe("连接失败");
  expect(codeLabel("connection", "flow_timeout", "en")).toBe("Connection timed out");
  expect([stageLabel("handshake", "zh"), reasonLabel("dnsFailed", "zh")]).toEqual(["握手", "域名解析失败"]);
  expect(codeLabel("connection", "control_connect_failed", "en")).toBe("Control channel connect failed");
  expect(reasonLabel("timeout", "zh")).toBe("超时");
  expect(reasonLabel("timeout", "en")).toBe("Timed out");
  expect([moduleLabel("dns", "zh"), codeLabel("dns", "E1", "en"), reasonLabel("constructor", "en")]).toEqual(["dns", "E1", "constructor"]);
});

it("forgets results when the device is gone, including late replies", async () => {
  const replies: Array<(r: Response) => void> = [];
  vi.stubGlobal("fetch", () => new Promise<Response>((resolve) => replies.push(resolve)));
  const runs = deviceRuns(api(), "a@x", "d1");
  const first = runs.run("health");
  replies[0]!(Response.json({ results: [{ node: "n1", ok: true }] }));
  await first;

  const second = runs.run("dns");
  replies[1]!(Response.json({ error: "No active session", code: "device_not_found" }, { status: 404 }));
  await second;
  expect(runs.state()).toMatchObject({ gone: true, outcome: null, nodes: [], running: "" });

  runs.forget();
  expect(runs.state().gone).toBe(false);
  const late = runs.run("current");
  runs.forget();
  replies[2]!(Response.json({ results: [{ node: "old", ok: true }] }));
  await late;
  expect(runs.state()).toMatchObject({ outcome: null, nodes: [], running: "" });

  // A 404 without the server's own error means the admin API is off, not that the device left.
  const off = runs.refreshDebug();
  replies[3]!(new Response("not found", { status: 404 }));
  await off;
  expect(runs.state().gone).toBe(false);
});

it("keeps the server's error code and retry time for the page to word", async () => {
  vi.stubGlobal("fetch", async () =>
    Response.json({ error: "Too many", code: "rate_limited" }, { status: 429, headers: { "Retry-After": "58" } }));
  const runs = deviceRuns(api(), "a@x", "d1");
  await runs.run("download");
  expect(runs.state().outcome?.failure).toEqual({ code: "server", message: "Too many", apiCode: "rate_limited", retryAfter: 58 });
});

it("tells untested rows from failures and offers only real nodes", async () => {
  const rows = [
    { node: "n1", ok: false, checkedAt: 5, reason: "not_measured" },
    { node: "n2", ok: false, checkedAt: 5, reason: "check_failed" },
    { node: "n3", ok: false, checkedAt: 5, reason: "marked_down" },
    { node: "member", group: "Auto", ok: true, checkedAt: 5, latencyMs: 0 },
    { ok: false, checkedAt: 5, reason: "truncated" },
  ];
  const read = readResults({ results: rows })!;
  expect(read.map(untested)).toEqual([true, false, false, false, false]);
  expect(read.map(measuredAt)).toEqual([null, 5, null, 5, 5]);
  expect(read.filter(isTruncation)).toHaveLength(1);
  expect(read[3]!.latencyMs).toBe(0);
  expect([probeReasonLabel("marked_down", "en"), probeReasonLabel("not_run", "zh"), probeReasonLabel("new_word", "zh")])
    .toEqual(["Marked down after failed connections", "时间用尽，未测试", "new_word"]);

  vi.stubGlobal("fetch", async () => Response.json({ results: rows }));
  const runs = deviceRuns(api(), "a@x", "d1");
  await runs.run("health");
  expect(runs.state().nodes).toEqual(["n1", "n2", "n3"]);
});

/** A server whose replies the test releases one by one. */
function held() {
  const replies: Array<(body: unknown, status?: number) => void> = [];
  vi.stubGlobal("fetch", () => new Promise<Response>((resolve) =>
    replies.push((body, status = 200) => resolve(Response.json(body, { status })))));
  return replies;
}
const off = (sessionGeneration?: number) => ({ enabled: false, delivered: true, sessionGeneration });
const ran = (node: string, sessionGeneration?: number) => ({ results: [{ node, ok: true }], sessionGeneration });

it("drops what an earlier sign-in of the same device produced, without seeing a revocation", async () => {
  const replies = held();
  const runs = deviceRuns(api(), "a@x", "d1");
  const first = runs.run("health");
  replies[0]!(ran("old", 1));
  await first;

  // The same sign-in again, as after switching pages: everything stays.
  const same = runs.refreshDebug();
  replies[1]!(off(1));
  await same;
  expect(runs.state()).toMatchObject({ nodes: ["old"], outcome: { kind: "health" }, resets: 0 });

  const late = runs.run("dns");
  const relogin = runs.refreshDebug();
  replies[3]!(off(2));
  await relogin;
  expect(runs.state()).toMatchObject({ nodes: [], outcome: null, running: "dns", resets: 1 });
  replies[2]!(ran("late", 1));
  await late;
  expect(runs.state()).toMatchObject({ nodes: [], running: "", outcome: { results: [], failure: { apiCode: "session_changed" } } });
});

it("keeps the new sign-in's own result and notices it from any reply", async () => {
  const replies = held();
  const runs = deviceRuns(api(), "a@x", "d1");
  const first = runs.run("health");
  replies[0]!(ran("old", 1));
  await first;

  // Noticed by the test itself.
  const second = runs.run("current");
  replies[1]!(ran("new", 2));
  await second;
  expect(runs.state()).toMatchObject({ nodes: ["new"], outcome: { kind: "current" }, resets: 1 });

  // Noticed by a refusal: the old candidates go with it.
  const refused = runs.run("dns");
  replies[2]!({ error: "offline", code: "device_offline", sessionGeneration: 3 }, 409);
  await refused;
  expect(runs.state()).toMatchObject({ nodes: [], outcome: { failure: { apiCode: "device_offline" } }, resets: 2 });

  // Noticed while a test is in flight: its answer from the new sign-in still counts.
  const running = runs.run("all");
  const toggle = runs.setDebug(false);
  replies[4]!(off(4));
  await toggle;
  replies[3]!(ran("newest", 4));
  await running;
  expect(runs.state()).toMatchObject({ nodes: ["newest"], outcome: { kind: "all" }, debugBusy: false, resets: 3 });

  // A late status reply from before is ignored; a later one that is simply lower is believed.
  const stale = runs.refreshDebug();
  const newer = runs.run("health");
  replies[6]!(ran("five", 5));
  await newer;
  replies[5]!({ enabled: true, delivered: true, remainingMs: 1000, sessionGeneration: 4 });
  await stale;
  expect(runs.state()).toMatchObject({ nodes: ["five"], debugUntil: 0 });
  const restored = runs.refreshDebug();
  replies[7]!(off(1));
  await restored;
  expect(runs.state()).toMatchObject({ nodes: [], outcome: null, debugKnown: true });
});

it("keeps results when the server does not name the sign-in", async () => {
  const replies = held();
  const runs = deviceRuns(api(), "a@x", "d1");
  const first = runs.run("health");
  replies[0]!(ran("n1"));
  await first;
  const query = runs.refreshDebug();
  replies[1]!(off());
  await query;
  expect(runs.state()).toMatchObject({ nodes: ["n1"], outcome: { kind: "health" }, resets: 0 });
});

it("names known log resources and keeps unknown ones", () => {
  expect([resourceLabel("ruleProvider", "zh"), resourceLabel("geoData", "en"), resourceLabel("other", "zh")])
    .toEqual(["规则集", "Geo data", "other"]);
});
