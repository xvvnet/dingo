import { readFailure, type ConfigFailure } from "../failure";

export type FlowStatus = "active" | "closed" | "blocked" | "failed" | "timeout";
export type ApplyStatus = "applied" | "pending" | "failed" | "offline";
export type DeviceVpnState = "connected" | "connecting" | "disconnecting" | "disconnected" | "error";
export type NetworkKind = "tcp" | "udp" | "";
export type BadgeTone = "" | "ok" | "info" | "warn" | "bad";

export type PresetKey = "1h" | "24h" | "7d" | "30d";
export type TimeRange = { preset: PresetKey } | { preset?: undefined; from: number; to: number };

export interface StatsSeriesPoint {
  at: number;
  uploaded: number;
  downloaded: number;
}

export interface StatsTopUser {
  email: string;
  uploaded: number;
  downloaded: number;
}

export interface StatsTopRoute {
  route: string;
  uploaded: number;
  downloaded: number;
  count: number;
}

export interface StatsTopDomain {
  domain: string;
  uploaded: number;
  downloaded: number;
  count: number;
}

export interface StatsResponse {
  uploaded: number;
  downloaded: number;
  reports: number;
  activeDevices: number;
  series: StatsSeriesPoint[];
  topUsers: StatsTopUser[];
  topRoutes: StatsTopRoute[];
  topDomains: StatsTopDomain[];
}

export interface DeviceSummary {
  email: string;
  deviceId: string;
  createdAt: number;
  lastSeenAt: number | null;
  revoked: boolean;
}

export interface DevicesResponse {
  devices: DeviceSummary[];
}

export interface ConnectionRecord {
  email: string;
  deviceId: string;
  startedAt: number;
  endedAt: number;
  domain: string;
  route: string[];
  uploaded: number;
  downloaded: number;
  rule?: string;
  policy?: string;
  outbound?: string;
  network?: string;
  status?: string;
  latencyMs?: number;
}

export interface ConnectionsResponse {
  total: number;
  connections: ConnectionRecord[];
}

export interface LiveFlow {
  id: string;
  startedAt: number;
  endedAt: number;
  domain: string;
  uploaded: number;
  downloaded: number;
  rule: string;
  policy: string;
  outbound: string;
  count: number;
  network: NetworkKind;
  status: FlowStatus | "";
  latency: number | null;
}

export interface LiveDevice {
  email: string;
  deviceId: string;
  online: boolean;
  lastSeenAt: number;
  revision: number;
  target: number;
  state: string;
  apply: ApplyStatus | "";
  failure?: ConfigFailure;
  uploaded: number;
  downloaded: number;
  activeTcp: number;
  partial: boolean;
  flows: LiveFlow[];
}

export interface LiveFlowWithDevice extends LiveFlow {
  device: LiveDevice;
}

export interface LiveResponse {
  devices?: unknown;
}

export const FLOW_STATUS_TONE: Readonly<Record<FlowStatus, BadgeTone>> = {
  active: "ok",
  closed: "",
  blocked: "warn",
  failed: "bad",
  timeout: "warn",
};

export const FLOW_STATUS_KEYS: readonly FlowStatus[] = ["active", "closed", "blocked", "failed", "timeout"];

export const APPLY_STATUS_TONE: Readonly<Record<ApplyStatus, BadgeTone>> = {
  applied: "ok",
  pending: "info",
  failed: "bad",
  offline: "",
};

export const DEV_STATE_TONE: Readonly<Record<DeviceVpnState, BadgeTone>> = {
  connected: "ok",
  connecting: "info",
  disconnecting: "info",
  disconnected: "",
  error: "bad",
};

export function isFlowStatus(v: unknown): v is FlowStatus {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(FLOW_STATUS_TONE, v);
}

export function isApplyStatus(v: unknown): v is ApplyStatus {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(APPLY_STATUS_TONE, v);
}

export function isDeviceVpnState(v: unknown): v is DeviceVpnState {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(DEV_STATE_TONE, v);
}

export function isNetworkKind(v: unknown): v is "tcp" | "udp" {
  return v === "tcp" || v === "udp";
}

export function arr<T>(x: unknown): T[] {
  return Array.isArray(x) ? (x as T[]) : [];
}

export function n0(x: unknown): number {
  const v = Number(x);
  return Number.isFinite(v) && v > 0 ? v : 0;
}

export function str(x: unknown, max = 256): string {
  if (typeof x !== "string") return "";
  return x.length > max ? x.slice(0, max) : x;
}

export function readFlow(raw: unknown): LiveFlow {
  const f = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const lat = f.latencyMs;
  return {
    id: str(f.id, 64),
    startedAt: n0(f.startedAt),
    endedAt: n0(f.endedAt),
    domain: str(f.domain),
    uploaded: n0(f.uploaded),
    downloaded: n0(f.downloaded),
    rule: str(f.rule),
    policy: str(f.policy),
    outbound: str(f.outbound),
    count: n0(f.count),
    network: isNetworkKind(f.network) ? f.network : "",
    status: isFlowStatus(f.status) ? f.status : "",
    latency: typeof lat === "number" && Number.isFinite(lat) && lat >= 0 ? lat : null,
  };
}

export function readLive(raw: unknown): LiveDevice[] {
  const list = raw && typeof raw === "object" ? (raw as LiveResponse).devices : null;
  const out: LiveDevice[] = [];
  for (const item of arr<unknown>(list)) {
    if (!item || typeof item !== "object") continue;
    const d = item as Record<string, unknown>;
    if (typeof d.deviceId !== "string" || !d.deviceId) continue;
    const rawApply = str(d.applyStatus, 24);
    const flows: LiveFlow[] = [];
    const rawFlows = arr<unknown>(d.flows);
    for (let i = 0; i < rawFlows.length && flows.length < 256; i += 1) {
      const entry = rawFlows[i];
      if (entry && typeof entry === "object") {
        flows.push(readFlow(entry));
      }
    }
    out.push({
      email: str(d.email, 254),
      deviceId: str(d.deviceId, 64),
      online: d.online === true,
      lastSeenAt: n0(d.lastSeenAt),
      revision: n0(d.revision),
      target: n0(d.targetRevision),
      state: str(d.state, 24),
      apply: isApplyStatus(rawApply) ? rawApply : "",
      failure: readFailure(d.failure),
      uploaded: n0(d.uploaded),
      downloaded: n0(d.downloaded),
      activeTcp: n0(d.activeTcp),
      partial: d.partial === true,
      flows,
    });
  }
  return out;
}
