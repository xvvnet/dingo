import { describe, expect, it } from "vitest";
import type { User } from "../api/types";
import type { DeviceRecord } from "../devices/identity";
import { readDevices } from "./data";
import { searchUsers } from "./search";

const user = (email: string) => ({ email }) as User;
const records = (email: string, ...devices: unknown[]): DeviceRecord[] =>
  readDevices({ devices }).map((row) => ({ ...row, email }));

const alice = user("Alice@example.test");
const bob = user("bob@example.test");
const carol = user("carol@example.test");
const byEmail = new Map([
  [alice.email, records(alice.email, { deviceId: "shared-device-id", deviceInfo: { name: "Living room", model: "Pixel 9", os: "android", osVersion: "16" } })],
  [bob.email, records(bob.email, { deviceId: "shared-device-id", deviceInfo: { name: "Study", model: "MacBookPro18,3", modelId: "Mac-18", os: "macos", osVersion: "15.5" } })],
  [carol.email, records(carol.email, { deviceId: "0123456789abcdef" })],
]);
const find = (query: string) =>
  searchUsers([alice, bob, carol], query, (email) => byEmail.get(email) ?? [], "en").map((u) => u.email);

describe("searching users", () => {
  it("returns everyone for an empty query", () => {
    expect(find("  ")).toEqual([alice.email, bob.email, carol.email]);
  });

  it("matches addresses regardless of case", () => {
    expect(find("ALICE@")).toEqual([alice.email]);
  });

  it("matches a device's name, model and system", () => {
    expect(find(" living ")).toEqual([alice.email]);
    expect(find("pixel 9")).toEqual([alice.email]);
    expect(find("mac-18")).toEqual([bob.email]);
    expect(find("Android 16")).toEqual([alice.email]);
    expect(find("macOS 15")).toEqual([bob.email]);
  });

  it("keeps accounts that share a device ID apart", () => {
    expect(find("study")).toEqual([bob.email]);
  });

  it("does not search identifiers or devices that reported nothing", () => {
    expect(find("shared-device")).toEqual([]);
    expect(find("device")).toEqual([]);
  });
});
