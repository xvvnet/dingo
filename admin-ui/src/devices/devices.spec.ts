import { describe, expect, it, vi } from "vitest";
import type { AdminApi } from "../api/client";
import { readDeviceInfo } from "../management/data";
import { flowKey, matchesLiveDevice, matchesLiveFlow } from "../traffic/liveLogic";
import { readLive } from "../traffic/types";
import { deviceDirectory } from "./directory";
import { describeDevice, type DeviceRecord } from "./identity";

const record = (deviceId: string, info: Record<string, string> | null): DeviceRecord => ({
  email: "a@x.test",
  deviceId,
  createdAt: 1,
  lastSeenAt: 2,
  revoked: false,
  info: readDeviceInfo(info),
});
const describeOne = (info: Record<string, string> | null, others: DeviceRecord[] = [], id = "0f3c9a51-7d2e-4b68-9f10-aaaaaaaaaaaa") =>
  describeDevice(id, readDeviceInfo(info), others, "en");

describe("describeDevice", () => {
  it("leads with the name, then model and system", () => {
    expect(describeOne({ name: "Office Mac", model: "MacBook Pro", os: "macOS", osVersion: "15.2" })).toEqual({
      name: "Office Mac",
      detail: "MacBook Pro · macOS 15.2",
      text: "Office Mac · MacBook Pro · macOS 15.2",
    });
    expect(describeOne({ name: "DESKTOP-1", os: "Windows", osVersion: "11" }).text).toBe("DESKTOP-1 · Windows 11");
  });

  it("tells iPhone from iPad only when the client reported it", () => {
    expect(describeOne({ modelId: "iPhone16,1", os: "iOS", osVersion: "18.2" }).text).toBe("iPhone · iOS 18.2");
    expect(describeOne({ model: "iPad Pro", os: "iOS" }).text).toBe("iPad Pro · iOS");
    expect(describeOne({ name: "Kitchen", modelId: "iPad14,3", os: "iOS" }).text).toBe("Kitchen · iPad · iOS");
  });

  it("uses the platform alone for clients that report nothing else", () => {
    expect(describeOne({ os: "iOS", osVersion: "18.2", arch: "arm64" })).toEqual({ name: "iOS 18.2", detail: "", text: "iOS 18.2" });
    expect(describeOne({ os: "android", osVersion: "15" }).name).toBe("Android 15");
  });

  it("reads what current mobile clients report", () => {
    expect(describeOne({ model: "iPhone", os: "iOS", osVersion: "18.2" }).text).toBe("iPhone · iOS 18.2");
    expect(describeOne({ model: "iPad", os: "iOS", osVersion: "18.2" }).text).toBe("iPad · iOS 18.2");
    expect(describeOne({ model: "Google Pixel 9", os: "Android", osVersion: "Android" }).text).toBe("Google Pixel 9 · Android");
    const windows = describeOne({ name: "PC", model: "Dell XPS", os: "Windows", osVersion: "11" });
    expect(windows.text).toBe("PC · Dell XPS · Windows 11");
  });

  it("never repeats the platform for records that only say Android", () => {
    expect(describeOne({ os: "Android", osVersion: "Android" }).text).toBe("Android");
    expect(describeOne({ model: "Android", os: "Android", osVersion: "Android" }).text).toBe("Android");
    expect(describeOne({ model: "Android", os: "android", osVersion: "15" }).text).toBe("Android 15");
  });

  it("falls back to a short identifier, never the whole one", () => {
    expect(describeOne(null).text).toBe("Device 0f3c9a51");
    expect(describeDevice("0f3c9a51-7d2e-4b68-9f10-aaaaaaaaaaaa", null, [], "zh").name).toBe("设备 0f3c9a51");
    expect(describeOne({ appVersion: "1.2.0" }).text).toBe("Device 0f3c9a51 · Dingo 1.2.0");
  });

  it("adds an identifier only to devices that would otherwise look the same", () => {
    const twin = record("77777777-0000-0000-0000-000000000000", { os: "iOS", osVersion: "17.0" });
    const windows = record("88888888-0000-0000-0000-000000000000", { os: "Windows" });
    expect(describeOne({ os: "iOS", osVersion: "18.2" }, [twin, windows]).name).toBe("iOS 18.2 #0f3c9a51");
    expect(describeOne({ os: "iOS", osVersion: "18.2" }, [windows]).name).toBe("iOS 18.2");
  });

  it("lengthens the identifier until it is unique among the user's devices", () => {
    const near = record("0f3c9a51-ffff-0000-0000-000000000000", null);
    expect(describeOne(null, [near]).name).toBe("Device 0f3c9a51-7d2");
  });
});

function fakeApi(answer: () => unknown) {
  const get = vi.fn(async () => answer());
  return { api: { get } as unknown as AdminApi, get };
}
const settle = () => new Promise((resolve) => setTimeout(resolve));

describe("deviceDirectory", () => {
  const rows = [
    { email: "a@x.test", deviceId: "shared", deviceInfo: { name: "Alice phone" } },
    { email: "b@x.test", deviceId: "shared", deviceInfo: { name: "Bob phone" } },
  ];

  it("answers many rows with one request and keys them by email and device ID", async () => {
    const { api, get } = fakeApi(() => ({ devices: rows }));
    const directory = deviceDirectory(api);
    for (let i = 0; i < 50; i += 1) directory.label("a@x.test", `shared`, "en");
    directory.label("b@x.test", "shared", "en");
    await settle();
    expect(get).toHaveBeenCalledTimes(1);
    expect(get).toHaveBeenCalledWith("/devices");
    expect(directory.label("A@x.test", "shared", "en").name).toBe("Alice phone");
    expect(directory.label("b@x.test", "shared", "en").name).toBe("Bob phone");
  });

  it("does not keep asking for a device the server does not list", async () => {
    const { api, get } = fakeApi(() => ({ devices: rows }));
    const directory = deviceDirectory(api);
    directory.find("a@x.test", "gone");
    await settle();
    directory.find("a@x.test", "gone");
    await settle();
    expect(get).toHaveBeenCalledTimes(1);
  });

  it("shares a store within a session and none across sessions", async () => {
    const first = fakeApi(() => ({ devices: rows }));
    const second = fakeApi(() => ({ devices: [] }));
    await deviceDirectory(first.api).refresh();
    expect(deviceDirectory(first.api).list("a@x.test")).toHaveLength(1);
    expect(deviceDirectory(second.api).list("a@x.test")).toHaveLength(0);
  });

  it("says when the latest load failed, until one succeeds", async () => {
    let fail = true;
    const { api } = fakeApi(() => {
      if (fail) throw new Error("offline");
      return { devices: rows };
    });
    const directory = deviceDirectory(api);
    await directory.refresh();
    expect(directory.failed()).toBe(true);
    fail = false;
    await directory.refresh();
    expect(directory.failed()).toBe(false);
  });

  it("keeps what it knows when a reload fails", async () => {
    let fail = false;
    const { api } = fakeApi(() => {
      if (fail) throw new Error("offline");
      return { devices: rows };
    });
    const directory = deviceDirectory(api);
    await directory.refresh();
    fail = true;
    await directory.refresh();
    expect(directory.list("a@x.test")).toHaveLength(1);
  });
});

describe("live filtering by device", () => {
  const [alice, bob] = readLive({
    devices: [
      { email: "a@x.test", deviceId: "shared", flows: [{ id: "1" }] },
      { email: "b@x.test", deviceId: "shared", flows: [{ id: "2" }] },
    ],
  });
  const flow = { selectedDev: "shared", selectedDevEmail: "a@x.test", email: "", flowStatus: "", network: "", policy: "", outbound: "", minLatency: 0, query: "" };

  it("does not mix accounts that share a device ID", () => {
    expect(matchesLiveFlow({ ...alice!.flows[0]!, device: alice! }, flow)).toBe(true);
    expect(matchesLiveFlow({ ...bob!.flows[0]!, device: bob! }, flow)).toBe(false);
  });

  it("keys flows of accounts that share a device ID apart", () => {
    const a = { ...alice!.flows[0]!, id: "1", device: alice! };
    expect(flowKey(a)).not.toBe(flowKey({ ...a, device: bob! }));
  });

  it("finds a device by the name shown for it", () => {
    const criteria = { email: "", devStatus: "" as const, query: "pixel", deviceText: () => "Pixel 9 · Android 15" };
    expect(matchesLiveDevice(alice!, criteria)).toBe(true);
    expect(matchesLiveDevice(alice!, { ...criteria, deviceText: undefined })).toBe(false);
  });
});
