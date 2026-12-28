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
  /** The route that may be claimed (`effectiveRoute`), leaf first. */
  route: string[];
  uploaded: number;
  downloaded: number;
  rule: string;
  policy: string;
  outbound: string;
  /** The hops between the group and the node that served the flow were not observed. */
  partial: boolean;
  network: NetworkKind;
  status: FlowStatus | "";
  latency: number | null;
  detail: FlowDetail;
}

export function fromRecord(c: ConnectionRecord): Row {
  const detail = readDetail(c.detail);
  const reported = arr<unknown>(c.route)
    .filter((x) => x != null && x !== "")
    .map(String);
  const effective = effectiveRoute(reported, str(c.outbound), detail);
  return {
    live: false,
    id: str(c.id, 64),
    email: str(c.email, 254),
    deviceId: str(c.deviceId, 64),
    startedAt: n0(c.startedAt),
    endedAt: n0(c.endedAt),
    domain: str(c.domain),
    route: effective.route,
    uploaded: n0(c.uploaded),
    downloaded: n0(c.downloaded),
    rule: str(c.rule),
    policy: str(c.policy),
    outbound: effective.outbound,
    partial: effective.partial,
    network: isNetworkKind(c.network) ? c.network : "",
    status: isFlowStatus(c.status) ? c.status : "",
    latency: readLatency(c.latencyMs),
    detail,
  };
}

/**
 * The route and outbound the Admin may claim. A client's `route` and `outbound` are chosen before
 * the dial, so a group such as load-balance can then use another node; `detail` says what
 * happened. Nothing is made up from `policy` or `outbound`. Applying this twice changes nothing.
 * `server/src/flow_detail.rs` applies the same rules to stored history.
 */
export function effectiveRoute(
  route: readonly string[],
  outbound: string,
  d: FlowDetail,
): { route: string[]; outbound: string; partial: boolean } {
  const state = d.routeState ?? (d.node ? "confirmed" : undefined);
  // Older clients say nothing about the dial: their row stays as reported.
  if (!state) {
    return { route: route.length ? [...route] : d.group ? [d.group] : [], outbound, partial: false };
  }
  const group = d.group || (route.length > 1 ? route[route.length - 1] : "");
  if (d.node && state !== "unresolved") {
    if (route[0] === d.node) return { route: [...route], outbound: d.node, partial: false };
    const path = group && group !== d.node ? [d.node, group] : [d.node];
    return { route: path, outbound: d.node, partial: path.length > 1 };
  }
  // A block is decided on the chain itself; nothing is dialed.
  if (state === "confirmed" && d.stage === "routing") {
    return { route: [...route], outbound: route[0] ?? "", partial: false };
  }
  return { route: group ? [group] : [], outbound: "", partial: false };
}

/** Why the shown route is not a confirmed, complete one, if it is not. */
export function routeNote(r: Row): "planned" | "unresolved" | "partialPath" | undefined {
  if (r.detail.routeState === "planned" || r.detail.routeState === "unresolved") return r.detail.routeState;
  return r.partial ? "partialPath" : undefined;
}

export function fromLive(f: LiveFlow, d: Pick<LiveDevice, "email" | "deviceId">): Row {
  const effective = effectiveRoute(f.route, f.outbound, f.detail);
  return {
    live: true,
    id: f.id,
    email: d.email,
    deviceId: d.deviceId,
    startedAt: f.startedAt,
    endedAt: f.endedAt,
    domain: f.domain,
    route: effective.route,
    uploaded: f.uploaded,
    downloaded: f.downloaded,
    rule: f.rule,
    policy: f.policy,
    outbound: effective.outbound,
    partial: effective.partial,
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
  // Only a client that says nothing about the dial: `policy` repeats the rule when there is no group.
  return r.live && !r.detail.routeState && r.policy !== r.rule ? r.policy : "";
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
  /** One Overview route row, exactly (`routeKeyOf`). History only: live rows are not requested. */
  routeKey: string;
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
  routeKey: "",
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

/** What `/stats` aggregates a route row under; `label` is leaf first and may be empty. */
export function routeKeyOf(label: string, unconfirmed: boolean): string {
  return JSON.stringify([label, unconfirmed]);
}

export function parseRouteKey(key: string): [label: string, unconfirmed: boolean] | null {
  try {
    const [label, unconfirmed] = JSON.parse(key) as unknown[];
    return typeof label === "string" && typeof unconfirmed === "boolean" ? [label, unconfirmed] : null;
  } catch {
    return null;
  }
}

/** Every text a route search may match: each hop, and the chain as stored and as shown. */
export function routeTexts(route: readonly string[]): string[] {
  const joined = [route, displayRoute(route)].flatMap((hops) =>
    [" → ", " › ", ">", " "].map((separator) => hops.join(separator)),
  );
  return [...route, ...joined];
}

/** Older rows and saved queries name the built-in targets by the client's labels. */
export function outboundMatches(outbound: string, wanted: string): boolean {
  const upper = outbound.toUpperCase();
  const label = ["DIRECT", "COMPATIBLE"].includes(upper)
    ? "直连"
    : ["REJECT", "REJECT-DROP", "PASS-RULE"].includes(upper)
      ? "拦截"
      : outbound;
  return outbound !== "" && (wanted === outbound || wanted === label);
}

/** Applies to live rows what the server applies to history. */
export function matchesFilters(r: Row, f: ConnectionFilters): boolean {
  if (f.outbound && !outboundMatches(r.outbound, f.outbound)) return false;
  const exact: [string, string | number | undefined][] = [
    [f.email, r.email],
    [f.deviceId, r.deviceId],
    [f.connectionId, r.id],
    [f.rule, r.rule],
    [f.policy, r.policy],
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
    if (!routeTexts(r.route).some((text) => text.toLowerCase().includes(needle))) return false;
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
