/** Which users the list search finds: by address, or by one of their own devices. */

import type { User } from "../api/types";
import { describeDevice, type DeviceRecord } from "../devices/identity";
import type { Lang } from "../format";

/**
 * `devicesOf` returns one user's devices only, so accounts that share a device ID never match through
 * each other. Devices that reported nothing about themselves are not searched.
 */
export function searchUsers(
  users: readonly User[],
  query: string,
  devicesOf: (email: string) => readonly DeviceRecord[],
  lang: Lang,
): User[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...users];
  const has = (value: string) => value.toLowerCase().includes(q);
  return users.filter((u) => {
    if (has(u.email)) return true;
    const devices = devicesOf(u.email);
    return devices.some(({ deviceId, info }) => {
      if (!info) return false;
      // As the device table words it, then as the client reported it.
      const label = describeDevice(deviceId, info, devices, lang);
      return [label.text, info.name, info.model, info.modelId, info.os, info.osVersion].some(has);
    });
  });
}
