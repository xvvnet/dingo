import { createSignal, type Accessor } from "solid-js";
import { ApiError, type AdminApi } from "../api/client";
import { deviceKey } from "../devices/identity";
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
  debugUntil: number;
  debugError: string;
}

export interface DeviceRuns {
  state: Accessor<RunState>;
  run(kind: Kind, node?: string): Promise<void>;
  setDebug(enabled: boolean): Promise<void>;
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
  const [state, setState] = createSignal<RunState>({ running: "", outcome: null, nodes: [], debugBusy: false, debugUntil: 0, debugError: "" });
  const patch = (next: Partial<RunState>) => setState((s) => ({ ...s, ...next }));
  const message = (e: unknown) => (e instanceof Error ? e.message : "");

  return {
    state,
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
      // Counted from the request, so the shown time never outlasts the device's.
      const started = Date.now();
      try {
        await api.request("POST", "/logs/debug", { email, deviceId, enabled }, AbortSignal.timeout(30_000));
        patch({ debugBusy: false, debugUntil: enabled ? started + DEBUG_MS : 0 });
      } catch (e) {
        patch({ debugBusy: false, debugError: message(e) });
      }
    },
  };
}
