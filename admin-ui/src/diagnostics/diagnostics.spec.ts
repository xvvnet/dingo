import { afterEach, expect, it, vi } from "vitest";
import { AdminApi } from "../api/client";
import { deviceKey, deviceLabels, readLogs, readNamedDevices, readResults } from "./data";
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

it("labels devices by name and model, telling twins apart without IDs", () => {
  const devices = readNamedDevices({
    devices: [
      { email: "a@x", deviceId: "secret-1", deviceInfo: { name: "Phone", model: "Pixel" } },
      { email: "a@x", deviceId: "secret-2", deviceInfo: { name: "Phone", model: "Pixel" } },
      { email: "a@x", deviceId: "secret-3" },
    ],
  });
  const labels = deviceLabels(devices, "en");
  expect(labels.get(deviceKey("a@x", "secret-1"))).toBe("Phone · Pixel");
  expect(labels.get(deviceKey("a@x", "secret-2"))).toBe("Phone · Pixel (2)");
  expect(labels.get(deviceKey("a@x", "secret-3"))).toBe("Unnamed device");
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
  expect(runs.state().outcome?.failure).toEqual({ code: "server", message: "Device is offline" });
  expect(timeoutOf("all")).toBeGreaterThan(timeoutOf("dns"));
});

it("tracks temporary DEBUG only after the server accepts it", async () => {
  vi.spyOn(Date, "now").mockReturnValue(1000);
  vi.stubGlobal("fetch", async () => Response.json({ error: "no" }, { status: 409 }));
  const runs = deviceRuns(api(), "a@x", "d1");
  await runs.setDebug(true);
  expect(runs.state()).toMatchObject({ debugUntil: 0, debugError: "no" });
  vi.stubGlobal("fetch", async () => Response.json({ ok: true }));
  await runs.setDebug(true);
  expect(runs.state()).toMatchObject({ debugUntil: 1000 + DEBUG_MS, debugError: "" });
  await runs.setDebug(false);
  expect(runs.state().debugUntil).toBe(0);
});
