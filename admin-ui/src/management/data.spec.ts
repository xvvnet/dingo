import { describe, expect, it } from "vitest";
import { errorText, infoText, initial, isAbort, qs, readDeviceInfo, readDevices, readLive, readUsage, shortId } from "./data";

describe("small helpers", () => {
  it("builds query strings, skipping empty values and encoding the rest", () => {
    expect(qs({})).toBe("");
    expect(qs({ email: "a+b@x.com", deviceId: "", from: 0, to: null, bucket: undefined })).toBe("?email=a%2Bb%40x.com&from=0");
  });
  it("shortens long device ids only", () => {
    expect(shortId("0123456789abcdef")).toBe("01234567");
    expect(shortId("short")).toBe("short");
    expect(shortId(null)).toBe("");
  });
  it("takes the first character, including astral ones, for the avatar", () => {
    expect(initial("alice@x.com")).toBe("A");
    expect(initial("  bob")).toBe("B");
    expect(initial("😀x")).toBe("😀");
    expect(initial("")).toBe("?");
  });
  it("tells aborts from failures and falls back for empty errors", () => {
    expect(isAbort(new DOMException("x", "AbortError"))).toBe(true);
    expect(isAbort(new Error("x"))).toBe(false);
    expect(errorText(new Error("boom"), "fallback")).toBe("boom");
    expect(errorText(new Error(""), "fallback")).toBe("fallback");
    expect(errorText("x", "fallback")).toBe("fallback");
  });
});

describe("device info is untrusted text", () => {
  it("strips control, bidi and zero-width characters, collapses whitespace and bounds length", () => {
    expect(infoText("  a\u202eb\u200bc\n\td  ")).toBe("a b c d");
    expect(infoText("x".repeat(500), 10)).toBe("xxxxxxxxxx");
    expect(infoText(14)).toBe("14");
    expect(infoText(true)).toBe("true");
    expect(infoText({})).toBe("");
    expect(infoText(NaN)).toBe("");
  });

  it("reads known keys, extra keys (at most 16) and drops empty or non-object info", () => {
    expect(readDeviceInfo(null)).toBeNull();
    expect(readDeviceInfo([])).toBeNull();
    expect(readDeviceInfo({ name: " ", model: "" })).toBeNull();
    const extra = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`k${i}`, `v${i}`]));
    const info = readDeviceInfo({ name: "Phone", os: "iOS", osVersion: 18, nested: { a: 1 }, ...extra })!;
    expect(info).toMatchObject({ name: "Phone", os: "iOS", osVersion: "18", model: "" });
    expect(info.extra).toHaveLength(15); // the cap is 16 unknown keys, and `nested` (no text) used one slot
    expect(info.extra[0]).toEqual(["k0", "v0"]);
  });
});

describe("API payload readers", () => {
  it("lists active devices first, newest activity first, and skips malformed rows", () => {
    const rows = readDevices({
      devices: [
        { deviceId: "old-revoked", revoked: true, lastSeenAt: 900, createdAt: 1 },
        { deviceId: "idle", lastSeenAt: null, createdAt: 2 },
        { deviceId: "recent", lastSeenAt: 500, createdAt: 3, deviceInfo: { model: "Pixel" } },
        { deviceId: "", lastSeenAt: 1 },
        { lastSeenAt: 1 },
        null,
        "x",
      ],
    });
    expect(rows.map((r) => r.deviceId)).toEqual(["recent", "idle", "old-revoked"]);
    expect(rows[0]!.info?.model).toBe("Pixel");
    expect(rows[1]!.lastSeenAt).toBeNull();
    expect(readDevices(undefined)).toEqual([]);
    expect(readDevices({ devices: "nope" })).toEqual([]);
  });

  it("reads only the online and deployment fields of /live", () => {
    expect(readLive({ devices: [
      { deviceId: "a", online: true, revision: 3, targetRevision: 4, applyStatus: "pending", flows: [{ x: 1 }] },
      { deviceId: "b", online: "yes", revision: -1, applyStatus: "<script>" },
      { online: true },
    ] })).toEqual([
      { email: "", deviceId: "a", state: "", online: true, revision: 3, target: 4, apply: "pending" },
      { email: "", deviceId: "b", state: "", online: false, revision: 0, target: 0, apply: "" },
    ]);
    expect(readLive(null)).toEqual([]);
  });

  it("coerces usage numbers", () => {
    expect(readUsage({ uploaded: 5, downloaded: "7", activeDevices: -2 })).toEqual({ uploaded: 5, downloaded: 7, activeDevices: 0 });
    expect(readUsage(undefined)).toEqual({ uploaded: 0, downloaded: 0, activeDevices: 0 });
  });
});
