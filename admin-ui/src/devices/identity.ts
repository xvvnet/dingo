/** How a device is named to an administrator. Pure, so every page and plain-text control says the same thing. */

import type { DeviceInfoView, DeviceRow } from "../management/data";
import type { Lang } from "../format";

export interface DeviceRecord extends DeviceRow {
  /** Lower-cased. */
  email: string;
}

export interface DeviceLabel {
  /** Device name, model or platform; carries a short identifier only when needed to tell devices apart. */
  name: string;
  /** Model and system, without repeating `name`. May be empty. */
  detail: string;
  /** Both on one line, for `<option>`, titles and confirmations. */
  text: string;
}

export const deviceKey = (email: string, deviceId: string): string => `${email.toLowerCase()}\n${deviceId}`;

const PLATFORMS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^ipad/i, "iPadOS"],
  [/^(ios|iphone)/i, "iOS"],
  [/^(mac|os ?x|darwin)/i, "macOS"],
  [/^win/i, "Windows"],
  [/^android/i, "Android"],
];

const platformOf = (os: string): string => PLATFORMS.find(([re]) => re.test(os))?.[1] ?? os;

/** "iPhone" or "iPad", only when the client said so. iOS alone does not tell them apart. */
function familyOf(info: DeviceInfoView): string {
  const hit = /^(iphone|ipad|ipod)/i.exec(info.modelId) ?? /^(iphone|ipad|ipod)/i.exec(info.model);
  return hit ? { iphone: "iPhone", ipad: "iPad", ipod: "iPod" }[hit[1]!.toLowerCase() as "iphone" | "ipad" | "ipod"] : "";
}

/** A name or model that only repeats the platform ("Android") says nothing about the device. */
function said(value: string, info: DeviceInfoView): string {
  const word = value.toLowerCase();
  return word === info.os.toLowerCase() || word === platformOf(info.os).toLowerCase() ? "" : value;
}

/** Platform and version. Some Android clients send "Android" as the version, which is not repeated. */
function systemOf(info: DeviceInfoView): string {
  const platform = platformOf(info.os);
  const version = platform && info.osVersion.toLowerCase().startsWith(platform.toLowerCase())
    ? info.osVersion.slice(platform.length).trim()
    : info.osVersion;
  return [platform, version].filter(Boolean).join(" ");
}

/** What two devices must differ in to be told apart without an identifier. Versions change, so they do not count. */
function identityKey(info: DeviceInfoView | null): string {
  if (!info) return "";
  const family = familyOf(info);
  const platform = platformOf(info.os);
  const model = said(info.model, info);
  const base = said(info.name, info) || model || family;
  if (!base && !platform) return "";
  return [base, model, family, platform].join("\n").toLowerCase();
}

/** At least eight characters, more while another of the user's devices starts the same way. */
function shortPrefix(deviceId: string, others: readonly DeviceRecord[]): string {
  if (deviceId.length <= 12) return deviceId;
  let length = 8;
  while (length < deviceId.length && others.some((o) => o.deviceId.startsWith(deviceId.slice(0, length)))) length += 4;
  return deviceId.slice(0, length);
}

/**
 * `siblings` are the devices of the same user (the device itself may be among them).
 * Without any reported information the name falls back to "Device 1a2b3c4d".
 */
export function describeDevice(
  deviceId: string,
  info: DeviceInfoView | null,
  siblings: readonly DeviceRecord[],
  lang: Lang,
): DeviceLabel {
  const others = siblings.filter((s) => s.deviceId !== deviceId);
  const short = shortPrefix(deviceId, others);
  const key = identityKey(info);
  if (!info || !key) {
    const name = `${lang === "en" ? "Device" : "设备"} ${short}`.trim();
    const version = info?.appVersion ? `Dingo ${info.appVersion}` : "";
    return { name, detail: version, text: [name, version].filter(Boolean).join(" · ") };
  }
  const family = familyOf(info);
  const system = systemOf(info);
  const model = said(info.model, info);
  const base = said(info.name, info) || model || family;
  let name = base || system;
  const parts: string[] = [];
  if (base) {
    if (model && model !== base) parts.push(model);
    if (family && !`${base} ${model}`.toLowerCase().includes(family.toLowerCase())) parts.push(family);
    if (system && system !== base) parts.push(system);
  }
  if (others.some((o) => identityKey(o.info) === key)) name = `${name} #${short}`;
  const detail = parts.join(" · ");
  return { name, detail, text: [name, detail].filter(Boolean).join(" · ") };
}
