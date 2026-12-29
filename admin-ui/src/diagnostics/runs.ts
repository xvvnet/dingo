import { createSignal, type Accessor } from "solid-js";
import { ApiError, type AdminApi } from "../api/client";
import { deviceKey } from "../devices/identity";
import { qs } from "../format";
import { readResults, type DiagnosticResult, type Kind } from "./data";

export const DEBUG_MS = 10 * 60_000;
export const timeoutOf = (kind: Kind) => (kind === "all" || kind === "health" || kind === "download" ? 120_000 : 60_000);

export type Failure =
  | { code: "timeout" | "invalid" }
  /** `apiCode` is the server's stable error code, so the page can word it in the current language. */
  | { code: "server"; message: string; apiCode: string; retryAfter?: number };

export interface Outcome {
  kind: Kind;
  node: string;
  finishedAt: number;
  results: DiagnosticResult[];
  failure?: Failure;
}

export interface RunState {
  running: Kind | "";
  /** The server no longer has a sign-in for this device (signed out, revoked or deleted). */
  gone: boolean;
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
  /** Counts how often everything was dropped, so a panel can clear its own input too. Not shown. */
  resets: number;
}

export interface DeviceRuns {
  state: Accessor<RunState>;
  run(kind: Kind, node?: string): Promise<void>;
  setDebug(enabled: boolean): Promise<void>;
  /** Read the server's setting; restores it after a reload and follows the device reconnecting. */
  refreshDebug(): Promise<void>;
  /** Drop everything learnt so far, including replies still on their way. */
  forget(): void;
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

const fieldOf = (e: unknown, name: "code" | "error"): string => {
  const data = e instanceof ApiError && e.data && typeof e.data === "object" ? (e.data as Record<string, unknown>) : {};
  return typeof data[name] === "string" ? (data[name] as string) : "";
};

/**
 * Which sign-in of the device a reply belongs to: a number that only grows with each new sign-in.
 * Null from a server that does not send it.
 */
function generationOf(body: unknown): number | null {
  const n = body && typeof body === "object" ? (body as Record<string, unknown>).sessionGeneration : null;
  return typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? n : null;
}

/** A 404 that carries the server's own error: the device, not the admin API, is what is missing. */
const isGone = (e: unknown) => e instanceof ApiError && e.status === 404 && !!fieldOf(e, "error");

/** Group rows of the health table name the group's current member, which may not be a node itself. */
const nodeNames = (kind: Kind, results: DiagnosticResult[]) =>
  results.filter((r) => r.node && !(kind === "health" && r.group) && r.reason !== "rejected" && r.reason !== "no_route").map((r) => r.node);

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
  const fresh: RunState = { running: "", gone: false, outcome: null, nodes: [], debugBusy: false, debugKnown: false, debugUntil: 0, debugDelivered: false, debugOffPending: false, debugError: "", debugQueryError: "", resets: 0 };
  const [state, setState] = createSignal<RunState>(fresh);
  const patch = (next: Partial<RunState>) => setState((s) => ({ ...s, ...next }));
  const message = (e: unknown) => (e instanceof Error ? e.message : "");
  // A reply is applied only while nothing newer has been sent.
  let sequence = 0;
  let querying = 0; // Sequence number of the status query in flight.
  let epoch = 0; // Moves on when the device's results are forgotten.

  let generation: number | null = null;

  const clear = (keep: Partial<RunState> = {}) => setState((s) => ({ ...fresh, ...keep, resets: s.resets + 1 }));
  const forget = () => {
    epoch++;
    sequence++;
    clear();
  };
  /**
   * Note which sign-in a reply came from; `sent` is the one known when its request left. A newer
   * sign-in drops everything learnt from the previous one, leaving requests in flight to finish.
   * False: the reply was overtaken by a newer sign-in and must not be used.
   */
  const observe = (next: number | null, sent: number | null) => {
    if (next === null || next === generation) return true;
    if (generation !== null) {
      // Lower with nothing learnt meanwhile is not a late reply: the server's database was restored.
      if (next < generation && sent !== generation) return false;
      clear({ running: state().running, debugBusy: state().debugBusy });
    }
    generation = next;
    return true;
  };
  const lost = () => {
    forget();
    patch({ gone: true });
  };

  const refreshDebug = async () => {
    if (state().debugBusy || (querying && querying === sequence)) return;
    const mine = (querying = ++sequence);
    const since = Date.now();
    const sent = generation;
    try {
      const body = await api.request("GET", "/logs/debug" + qs({ email, deviceId }), undefined, AbortSignal.timeout(15_000));
      if (mine !== sequence) return;
      const reply = readDebug(body, since);
      if (!reply) return void patch({ debugQueryError: "invalid" });
      if (!observe(generationOf(body), sent)) return;
      const { until, delivered } = reply;
      const previous = state().debugUntil;
      patch({
        gone: false,
        debugKnown: true,
        // A window that ran out stays on show as expired rather than merely off.
        debugUntil: until || (previous && previous <= Date.now() ? previous : 0),
        debugDelivered: delivered,
        debugOffPending: !until && !delivered && state().debugOffPending,
        debugQueryError: "",
      });
    } catch (e) {
      if (mine !== sequence) return;
      if (isGone(e)) return lost();
      patch({ debugQueryError: message(e) || "failed" });
    } finally {
      if (querying === mine) querying = 0;
    }
  };

  return {
    state,
    refreshDebug,
    forget,
    async run(kind, node = "") {
      if (state().running || (kind === "node" && !node)) return;
      patch({ running: kind });
      const mine = epoch;
      const sent = generation;
      const { resets } = state();
      const signal = AbortSignal.timeout(timeoutOf(kind));
      const done = (from: number | null, results: DiagnosticResult[], failure?: Failure) => {
        if (mine !== epoch) return;
        // An answer that names no sign-in cannot be placed once the device has signed in again.
        const usable = from === null ? state().resets === resets : observe(from, sent);
        if (!usable) {
          results = [];
          failure = { code: "server", message: "", apiCode: "session_changed" };
        }
        const nodes = [...new Set([...state().nodes, ...nodeNames(kind, results)])];
        patch({ running: "", nodes, outcome: { kind, node, finishedAt: Date.now(), results, failure } });
      };
      try {
        const body = await api.request("POST", "/diagnostics", { email, deviceId, kind, ...(kind === "node" ? { node } : {}) }, signal);
        const results = readResults(body);
        done(generationOf(body), results ?? [], results ? undefined : { code: "invalid" });
      } catch (e) {
        const apiCode = fieldOf(e, "code");
        if (apiCode === "device_not_found") {
          if (mine === epoch) lost();
          return;
        }
        // A coded 504 is the server's own answer; an uncoded one comes from something in between.
        const timedOut = signal.aborted || (!apiCode && e instanceof ApiError && (e.status === 408 || e.status === 504));
        done(generationOf(e instanceof ApiError ? e.data : null), [], timedOut ? { code: "timeout" } : { code: "server", message: message(e), apiCode, retryAfter: e instanceof ApiError ? e.retryAfter : undefined });
      }
    },
    async setDebug(enabled) {
      if (state().debugBusy) return;
      patch({ debugBusy: true, debugError: "" });
      const mine = epoch;
      sequence++; // Overtakes any status query in flight; none starts while this one is busy.
      const since = Date.now();
      const sent = generation;
      const { resets } = state();
      try {
        const body = await api.request("POST", "/logs/debug", { email, deviceId, enabled }, AbortSignal.timeout(30_000));
        const reply = readDebug(body, since);
        if (!reply) throw new Error("invalid response");
        if (mine !== epoch) return;
        if (!observe(generationOf(body), sent)) return void patch({ debugBusy: false });
        patch({
          debugBusy: false,
          debugKnown: true,
          debugUntil: reply.until,
          debugDelivered: reply.delivered,
          debugOffPending: !enabled && !reply.delivered,
          debugQueryError: "",
        });
      } catch (e) {
        if (mine !== epoch) return;
        if (isGone(e)) return lost();
        patch({ debugBusy: false, debugError: state().resets === resets ? message(e) : "" });
        // The server may have applied it before the reply was lost.
        await refreshDebug();
      }
    },
  };
}
