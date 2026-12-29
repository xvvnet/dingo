import {
  arr,
  isFlowStatus,
  isNetworkKind,
  n0,
  readDetail,
  readLatency,
  str,
  type ConnectionRecord,
  type FlowDetail,
  type FlowStatus,
  type LiveDevice,
  type LiveFlow,
  type NetworkKind,
  type TimeRange,
} from "./types";

/** One row of the connection table, from either `/connections` or `/live`. */
export interface Row {
  live: boolean;
  id: string;
  email: string;
  deviceId: string;
  startedAt: number;
  endedAt: number;
  domain: string;
  /** Raw order, leaf first, as the server stores and filters it. */
  route: string[];
  uploaded: number;
  downloaded: number;
  rule: string;
  policy: string;
  outbound: string;
  network: NetworkKind;
  status: FlowStatus | "";
  latency: number | null;
  detail: FlowDetail;
}

export function fromRecord(c: ConnectionRecord): Row {
  const detail = readDetail(c.detail);
  let route = arr<unknown>(c.route)
    .filter((x) => x != null && x !== "")
    .map(String);
  if (!route.length) route = [detail.node, detail.group].filter((x): x is string => Boolean(x));
  return {
    live: false,
    id: str(c.id, 64),
    email: str(c.email, 254),
    deviceId: str(c.deviceId, 64),
    startedAt: n0(c.startedAt),
    endedAt: n0(c.endedAt),
    domain: str(c.domain),
    route,
    uploaded: n0(c.uploaded),
    downloaded: n0(c.downloaded),
    rule: str(c.rule),
    policy: str(c.policy),
    outbound: str(c.outbound),
    network: isNetworkKind(c.network) ? c.network : "",
    status: isFlowStatus(c.status) ? c.status : "",
    latency: readLatency(c.latencyMs),
    detail,
  };
}

/** The reported chain, leaf first, or node and group for clients that send none. */
export function liveRoute(f: LiveFlow): string[] {
  if (f.route.length) return f.route;
  const node = f.detail.node || f.outbound;
  // `policy` repeats the rule label when there is no group.
  const group = f.detail.group || (f.policy !== f.rule ? f.policy : "");
  return [node, group === node ? "" : group].filter(Boolean);
}

export function fromLive(f: LiveFlow, d: Pick<LiveDevice, "email" | "deviceId">): Row {
  return {
    live: true,
    id: f.id,
    email: d.email,
    deviceId: d.deviceId,
    startedAt: f.startedAt,
    endedAt: f.endedAt,
    domain: f.domain,
    route: liveRoute(f),
    uploaded: f.uploaded,
    downloaded: f.downloaded,
    rule: f.rule,
    policy: f.policy,
    outbound: f.outbound,
    network: f.network,
    // Older clients send no status; an unended flow is active, and the Active filter must find it.
    status: f.status || (f.endedAt ? "" : "active"),
    latency: f.latency,
    detail: f.detail,
  };
}

/** Display order follows the selection: group → node. */
export function displayRoute(route: readonly string[]): string[] {
  return [...route].reverse();
}

/** The same, for the `a → b` labels of `/stats`. The raw label remains the filter value. */
export function displayRouteLabel(label: string): string {
  return displayRoute(label.split(" → ")).join(" → ");
}

export function groupOf(r: Row): string {
  if (r.detail.group) return r.detail.group;
  if (r.route.length > 1) return r.route[r.route.length - 1];
  return r.live && r.policy !== r.rule ? r.policy : "";
}

export function outboundOf(r: Row): string {
  return r.detail.node || r.outbound;
}

/** Whether a range covers the present, where active connections belong. */
export function rangeIncludesNow(range: TimeRange, now = Date.now()): boolean {
  return range.preset !== undefined || (range.from <= now && range.to >= now);
}

export function parsePort(raw: string): number | undefined {
  const text = raw.trim();
  if (!/^\d{1,5}$/.test(text)) return undefined;
  const port = Number(text);
  return port > 0 && port <= 65535 ? port : undefined;
}

export interface ConnectionFilters {
  email: string;
  deviceId: string;
  /** Exact connection, set only by navigation from a log entry. */
  connectionId: string;
  domain: string;
  route: string;
  rule: string;
  policy: string;
  outbound: string;
  network: string;
  status: string;
  stage: string;
  reason: string;
  port: string;
  appProtocol: string;
  proxyProtocol: string;
}

/** Every connection filter, emptied: navigation into Connections starts from this. */
export const NO_FILTERS: Readonly<ConnectionFilters> = {
  email: "",
  deviceId: "",
  connectionId: "",
  domain: "",
  route: "",
  rule: "",
  policy: "",
  outbound: "",
  network: "",
  status: "",
  stage: "",
  reason: "",
  port: "",
  appProtocol: "",
  proxyProtocol: "",
};

/** Applies to live rows what the server applies to history. */
export function matchesFilters(r: Row, f: ConnectionFilters): boolean {
  const exact: [string, string | number | undefined][] = [
    [f.email, r.email],
    [f.deviceId, r.deviceId],
    [f.connectionId, r.id],
    [f.rule, r.rule],
    [f.policy, r.policy],
    [f.outbound, r.outbound],
    [f.network, r.network],
    [f.status, r.status],
    [f.stage, r.detail.stage],
    [f.reason, r.detail.reason],
    [f.appProtocol, r.detail.appProtocol],
    [f.proxyProtocol.toLowerCase(), r.detail.proxyProtocol],
  ];
  if (exact.some(([want, got]) => want && want !== got)) return false;
  const port = parsePort(f.port);
  if (port !== undefined && port !== r.detail.port) return false;
  if (f.domain && !r.domain.toLowerCase().includes(f.domain.toLowerCase())) return false;
  if (f.route) {
    const needle = f.route.toLowerCase();
    const joined = [" → ", ">", " "].map((separator) => r.route.join(separator));
    const hit = [...r.route, ...joined].some((text) => text.toLowerCase().includes(needle));
    if (!hit) return false;
  }
  return true;
}

export interface MergedRows {
  keys: string[];
  byKey: Map<string, Row>;
  active: number;
}

/**
 * Active connections first (newest start first), then history in the server's order.
 * A connection is identified by user, device and id; once history has it, its live entry is stale.
 * Rows without an id (older data) are never merged.
 */
export function mergeRows(live: readonly Row[], history: readonly Row[]): MergedRows {
  const byKey = new Map<string, Row>();
  const seen = new Map<string, number>();
  const keyOf = (r: Row) => {
    // JSON keeps the parts apart whatever characters they hold.
    if (r.id) return JSON.stringify([r.email, r.deviceId, r.id]);
    const base = JSON.stringify([r.email, r.deviceId, r.startedAt, r.endedAt, r.domain, r.route]);
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return `${base}|#${n}`;
  };
  const past = history.map((r) => [keyOf(r), r] as const);
  const ended = new Set(past.map(([k]) => k));
  const activeKeys: string[] = [];
  for (const r of [...live].sort((a, b) => b.startedAt - a.startedAt)) {
    if (r.endedAt || (r.status !== "" && r.status !== "active")) continue;
    const k = keyOf(r);
    if (ended.has(k) || byKey.has(k)) continue;
    byKey.set(k, { ...r, status: "active" });
    activeKeys.push(k);
  }
  const keys = [...activeKeys];
  for (const [k, r] of past) {
    if (byKey.has(k)) continue;
    byKey.set(k, r);
    keys.push(k);
  }
  return { keys, byKey, active: activeKeys.length };
}
