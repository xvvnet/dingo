/**
 * One list of every user's devices per signed-in session, from `GET /devices`.
 *
 * Rows look devices up by email and device ID; unknown ones are collected and answered by a single
 * request. The store hangs off the session's `AdminApi`, so signing out discards it with the client.
 */

import { createSignal } from "solid-js";
import type { AdminApi } from "../api/client";
import type { Lang } from "../format";
import { arr, readDevices, str } from "../management/data";
import { describeDevice, deviceKey, type DeviceLabel, type DeviceRecord } from "./identity";

export interface DeviceDirectory {
  /** Reactive. An unknown pair schedules a reload, once. */
  find(email: string, deviceId: string): DeviceRecord | undefined;
  /** Reactive. The user's devices, active and most recently seen first. */
  list(email: string): readonly DeviceRecord[];
  /** Reactive. Always returns something readable, even before the list arrives. */
  label(email: string, deviceId: string, lang: Lang): DeviceLabel;
  /** Takes over an answer to `GET /devices?email=…` that a page fetched anyway. */
  put(email: string, response: unknown): void;
  /** Reloads every user's devices. Never rejects: what is already known stays on failure. */
  refresh(): Promise<void>;
  /** Reactive. True while the latest load of every user's devices has failed. */
  failed(): boolean;
}

type ByEmail = ReadonlyMap<string, readonly DeviceRecord[]>;

const recordsOf = (email: string, response: unknown): DeviceRecord[] =>
  readDevices(response).map((row) => ({ ...row, email }));

function parseAll(response: unknown): ByEmail {
  const rows = new Map<string, unknown[]>();
  for (const row of arr((response as { devices?: unknown } | null)?.devices)) {
    const email = str((row as { email?: unknown } | null)?.email, 254).toLowerCase();
    if (!email) continue;
    const list = rows.get(email);
    if (list) list.push(row);
    else rows.set(email, [row]);
  }
  return new Map([...rows].map(([email, devices]) => [email, recordsOf(email, { devices })]));
}

function createDirectory(api: AdminApi): DeviceDirectory {
  const [byEmail, setByEmail] = createSignal<ByEmail>(new Map());
  const [failed, setFailed] = createSignal(false);
  /** Pairs already answered for by a request, so a device the server does not list is not asked for again. */
  const asked = new Set<string>();
  /** Pairs missed while a request was already on its way, which may or may not answer for them. */
  const late = new Map<string, { email: string; deviceId: string }>();
  let running: Promise<void> | null = null;
  let again = false;
  let queued = false;

  const run = (): Promise<void> => {
    if (running) {
      again = true;
      return running;
    }
    running = (async () => {
      do {
        again = false;
        late.clear();
        try {
          setByEmail(parseAll(await api.get<unknown>("/devices")));
          setFailed(false);
          if ([...late.values()].some((m) => !list(m.email).some((d) => d.deviceId === m.deviceId))) again = true;
        } catch {
          // Names are optional: rows keep their short identifiers until a later reload succeeds.
          setFailed(true);
        }
      } while (again);
      running = null;
    })();
    return running;
  };

  const want = (email: string, deviceId: string) => {
    const key = deviceKey(email, deviceId);
    if (asked.has(key)) return;
    asked.add(key);
    if (running) late.set(key, { email, deviceId });
    if (running || queued) return;
    queued = true;
    queueMicrotask(() => {
      queued = false;
      void run();
    });
  };

  const list = (email: string): readonly DeviceRecord[] => byEmail().get(email.toLowerCase()) ?? [];

  const find = (email: string, deviceId: string) => {
    const hit = list(email).find((d) => d.deviceId === deviceId);
    if (!hit && email && deviceId) want(email, deviceId);
    return hit;
  };

  return {
    find,
    list,
    failed,
    label: (email, deviceId, lang) => describeDevice(deviceId, find(email, deviceId)?.info ?? null, list(email), lang),
    put(email, response) {
      const key = email.toLowerCase();
      setByEmail((prev) => new Map(prev).set(key, recordsOf(key, response)));
    },
    refresh() {
      asked.clear();
      return run();
    },
  };
}

const directories = new WeakMap<AdminApi, DeviceDirectory>();

export function deviceDirectory(api: AdminApi): DeviceDirectory {
  let directory = directories.get(api);
  if (!directory) directories.set(api, (directory = createDirectory(api)));
  return directory;
}
