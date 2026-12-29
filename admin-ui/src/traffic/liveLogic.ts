import { deviceKey } from "../devices/identity";
import { effectiveRoute, outboundMatches, routeTexts } from "./connLogic";
import type { LiveDevice, LiveFlowWithDevice } from "./types";

export type DeviceFilter = "" | "online" | "offline" | "applied" | "pending" | "failed";
export type FlowSort = "new" | "traffic" | "latency";

export interface LiveDeviceFilterCriteria {
  email: string;
  devStatus: DeviceFilter;
  query: string;
  /** The name shown for a device, so that searching finds it. */
  deviceText?: (d: LiveDevice) => string;
}

export interface LiveFlowFilterCriteria {
  email: string;
  selectedDev: string;
  selectedDevEmail?: string;
  deviceText?: (d: LiveDevice) => string;
  flowStatus: string;
  network: string;
  policy: string;
  outbound: string;
  minLatency: number;
  appProtocol?: string;
  query: string;
}

export function flowKey(f: LiveFlowWithDevice): string {
  return `f|${deviceKey(f.device.email, f.device.deviceId)}|${f.id || `${f.startedAt}|${f.domain}`}`;
}

export function compareLiveDevices(a: LiveDevice, b: LiveDevice): number {
  return (
    Number(b.online) - Number(a.online) ||
    a.email.localeCompare(b.email) ||
    (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0)
  );
}

export function compareLiveFlows(a: LiveFlowWithDevice, b: LiveFlowWithDevice, sort: FlowSort): number {
  if (sort === "traffic") {
    const diff = b.uploaded + b.downloaded - (a.uploaded + a.downloaded);
    if (diff !== 0) return diff;
  } else if (sort === "latency") {
    if ((a.latency == null) !== (b.latency == null)) return a.latency == null ? 1 : -1;
    if (a.latency !== b.latency && a.latency != null && b.latency != null) return b.latency - a.latency;
  }
  return b.startedAt - a.startedAt || (a.domain < b.domain ? -1 : a.domain > b.domain ? 1 : 0);
}

export function matchesLiveDevice(d: LiveDevice, c: LiveDeviceFilterCriteria): boolean {
  if (c.email && d.email !== c.email) return false;
  if (c.devStatus === "online" && !d.online) return false;
  if (c.devStatus === "offline" && d.online) return false;
  if (
    (c.devStatus === "applied" || c.devStatus === "pending" || c.devStatus === "failed") &&
    d.apply !== c.devStatus
  ) {
    return false;
  }
  if (!c.query) return true;
  return `${d.email}\n${d.deviceId}\n${d.state}\n${c.deviceText?.(d) ?? ""}`.toLowerCase().includes(c.query);
}

export function matchesLiveFlow(f: LiveFlowWithDevice, c: LiveFlowFilterCriteria): boolean {
  if (c.email && f.device.email !== c.email) return false;
  if (c.selectedDev && f.device.deviceId !== c.selectedDev) return false;
  if (c.selectedDev && c.selectedDevEmail && f.device.email !== c.selectedDevEmail) return false;
  if (c.flowStatus && f.status !== c.flowStatus) return false;
  if (c.network && f.network !== c.network) return false;
  if (c.appProtocol && f.detail.appProtocol !== c.appProtocol) return false;
  if (c.policy && f.policy !== c.policy) return false;
  const effective = effectiveRoute(f.route, f.outbound, f.detail);
  if (c.outbound && !outboundMatches(effective.outbound, c.outbound)) return false;
  if (c.minLatency && !(f.latency != null && f.latency >= c.minLatency)) return false;
  if (!c.query) return true;
  // The raw preselection is left out, so a node the flow never used cannot be found.
  return `${routeTexts(effective.route).join("\n")}\n${f.domain}\n${f.device.email}\n${f.device.deviceId}\n${f.rule}\n${f.policy}\n${effective.outbound}\n${f.detail.group ?? ""}\n${c.deviceText?.(f.device) ?? ""}`
    .toLowerCase()
    .includes(c.query);
}
