import { createSignal, type Accessor } from "solid-js";
import { ApiError, type AdminApi } from "../api/client";
import { deviceKey } from "../devices/identity";
import { qs } from "../format";
import { readResults, type DiagnosticResult, type Kind } from "./data";

export const DEBUG_MS = 10 * 60_000;
export const timeoutOf = (kind: Kind) => (kind === "all" || kind === "health" || kind === "download" ? 120_000 : 60_000);

export type Failure = { code: "timeout" | "invalid" } | { code: "server"; message: string };

export interface Outcome {
  kind: Kind;
  node: string;
  finishedAt: number;
  results: DiagnosticResult[];
  failure?: Failure;
}

export interface RunState {
  running: Kind | "";
  outcome: Outcome | null;
  /** Node names learnt from earlier results, offered for single-node tests. */
  nodes: string[];
  debugBusy: boolean;
  /** Whether the server has told this panel the current DEBUG setting. */
  debugKnown: boolean;
  /** Local deadline; stays set after it passes so the panel can say it expired. 0: off. */
  debugUntil: number;
  /** The current setting reached a connected, debug-capable client. */
  debugDelivered: boolean;
  /** Turned off here while the device could not be told. */
  debugOffPending: boolean;
  debugError: string;
  debugQueryError: string;
}

export interface DeviceRuns {
  state: Accessor<RunState>;
  run(kind: Kind, node?: string): Promise<void>;
  setDebug(enabled: boolean): Promise<void>;
  /** Read the server's setting; restores it after a reload and follows the device reconnecting. */
  refreshDebug(): Promise<void>;
}

/** `since` is when the request left, so the shown time never outlasts the device's. */
function readDebug(body: unknown, since: number): { until: number; delivered: boolean } | null {
  const r = body && typeof body === "object" ? (body as Record<string, unknown>) : {};
  if (typeof r.enabled !== "boolean") return null;
  const delivered = r.delivered === true;
  if (!r.enabled) return { until: 0, delivered };
  const left = typeof r.remainingMs === "number" ? r.remainingMs : typeof r.expiresAt === "number" ? r.expiresAt - since : DEBUG_MS;
  return { until: since + Math.min(DEBUG_MS, Math.max(0, left)), delivered };
}

// One entry per signed-in API and device. Every panel showing a device shares it, so a test cannot
// be started twice and a late reply only ever lands on the device it was asked about.
const sessions = new WeakMap<AdminApi, Map<string, DeviceRuns>>();

export function deviceRuns(api: AdminApi, email: string, deviceId: string): DeviceRuns {
  let byDevice = sessions.get(api);
  if (!byDevice) sessions.set(api, (byDevice = new Map()));
  const key = deviceKey(email, deviceId);
  let runs = byDevice.get(key);
  if (!runs) byDevice.set(key, (runs = create(api, email, deviceId)));
  return runs;
}

function create(api: AdminApi, email: string, deviceId: string): DeviceRuns {
  const [state, setState] = createSignal<RunState>({ running: "", outcome: null, nodes: [], debugBusy: false, debugKnown: false, debugUntil: 0, debugDelivered: false, debugOffPending: false, debugError: "", debugQueryError: "" });
  const patch = (next: Partial<RunState>) => setState((s) => ({ ...s, ...next }));
  const message = (e: unknown) => (e instanceof Error ? e.message : "");
  // A reply is applied only while nothing newer has been sent.
  let sequence = 0;
  let querying = 0; // Sequence number of the status query in flight.

  const refreshDebug = async () => {
    if (state().debugBusy || (querying && querying === sequence)) return;
    const mine = (querying = ++sequence);
    const since = Date.now();
    try {
      const reply = readDebug(await api.request("GET", "/logs/debug" + qs({ email, deviceId }), undefined, AbortSignal.timeout(15_000)), since);
      if (mine !== sequence) return;
      if (!reply) return void patch({ debugQueryError: "invalid" });
      const { until, delivered } = reply;
      const previous = state().debugUntil;
      patch({
        debugKnown: true,
        // A window that ran out stays on show as expired rather than merely off.
        debugUntil: until || (previous && previous <= Date.now() ? previous : 0),
        debugDelivered: delivered,
        debugOffPending: !until && !delivered && state().debugOffPending,
        debugQueryError: "",
      });
    } catch (e) {
      if (mine !== sequence) return;
      // 404: the device is no longer signed in, so no window applies to it.
      const gone = e instanceof ApiError && e.status === 404;
      patch({ debugQueryError: message(e) || "failed", ...(gone ? { debugKnown: false, debugUntil: 0, debugOffPending: false } : {}) });
    } finally {
      if (querying === mine) querying = 0;
    }
  };

  return {
    state,
    refreshDebug,
    async run(kind, node = "") {
      if (state().running || (kind === "node" && !node)) return;
      patch({ running: kind });
      const signal = AbortSignal.timeout(timeoutOf(kind));
      const done = (results: DiagnosticResult[], failure?: Failure) => {
        const nodes = [...new Set([...state().nodes, ...results.map((r) => r.node).filter(Boolean)])];
        patch({ running: "", nodes, outcome: { kind, node, finishedAt: Date.now(), results, failure } });
      };
      try {
        const body = await api.request("POST", "/diagnostics", { email, deviceId, kind, ...(kind === "node" ? { node } : {}) }, signal);
        const results = readResults(body);
        done(results ?? [], results ? undefined : { code: "invalid" });
      } catch (e) {
        const timedOut = signal.aborted || (e instanceof ApiError && (e.status === 408 || e.status === 504));
        done([], timedOut ? { code: "timeout" } : { code: "server", message: message(e) });
      }
    },
    async setDebug(enabled) {
      if (state().debugBusy) return;
      patch({ debugBusy: true, debugError: "" });
      sequence++; // Overtakes any status query in flight; none starts while this one is busy.
      const since = Date.now();
      try {
        const reply = readDebug(await api.request("POST", "/logs/debug", { email, deviceId, enabled }, AbortSignal.timeout(30_000)), since);
        if (!reply) throw new Error("invalid response");
        patch({
          debugBusy: false,
          debugKnown: true,
          debugUntil: reply.until,
          debugDelivered: reply.delivered,
          debugOffPending: !enabled && !reply.delivered,
          debugQueryError: "",
        });
      } catch (e) {
        patch({ debugBusy: false, debugError: message(e) });
        // The server may have applied it before the reply was lost.
        await refreshDebug();
      }
    },
  };
}
