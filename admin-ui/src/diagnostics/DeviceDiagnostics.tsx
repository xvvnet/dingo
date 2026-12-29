import { For, Show, createEffect, createMemo, createSignal, createUniqueId, on, onCleanup } from "solid-js";
import type { AdminApi } from "../api/client";
import { deviceDirectory } from "../devices/directory";
import { bytesParts, dateLong } from "../format";
import type { Language } from "../shared";
import { KINDS, isTruncation, measuredAt, untested, type Kind } from "./data";
import { t, type MessageKey } from "./i18n";
import { probeReasonLabel } from "./names";
import { deviceRuns, type Failure } from "./runs";
import "./diagnostics.css";

export interface DeviceDiagnosticsProps {
  api: AdminApi;
  lang: Language;
  email: string;
  deviceId: string;
  /** False while the hosting page is hidden; pauses the countdown and the DEBUG status reads. */
  active?: boolean;
  /** Shown in the heading. Pass a name or model, never the raw ID. */
  deviceName?: string;
  revoked?: boolean;
}

const ERROR_CODES = [
  "no_config", "device_offline", "unsupported_client", "tunnel_inactive", "revision_mismatch", "probe_busy",
  "session_changed", "rate_limited", "server_busy", "probe_timeout", "probe_failed", "unknown_node",
] as const;
const errorKey = (code: string): MessageKey | "" => {
  const known = ERROR_CODES.find((c) => c === code);
  return known ? `e.${known}` : "";
};

const size = (bytes: number) => bytesParts(bytes).join(" ");
const DEBUG_POLL_MS = 5000;

/**
 * On-demand diagnostics and temporary DEBUG logging for one device. Nothing runs on the device
 * without a click; only the DEBUG setting is read from the server.
 *
 * To embed (for example in a Users device row):
 *   <DeviceDiagnostics api={props.api} lang={props.lang()} active={props.active()}
 *     email={email} deviceId={d.deviceId} deviceName={d.info?.name || d.info?.model} revoked={d.revoked} />
 * Its styles come with the import. Running tests and results are kept per device, so unmounting is safe.
 */
export function DeviceDiagnostics(props: DeviceDiagnosticsProps) {
  const ids = createUniqueId();
  const runs = createMemo(() => deviceRuns(props.api, props.email, props.deviceId));
  const state = () => runs().state();
  const [node, setNode] = createSignal("");
  const [now, setNow] = createSignal(Date.now());
  // Another device, or a new sign-in of this one: what was typed belongs to the old results.
  const resets = createMemo(() => state().resets);
  createEffect(on([runs, resets], () => setNode("")));
  const dead = () => props.revoked === true || state().gone;

  // A revoked sign-in takes its results and DEBUG window with it.
  createEffect(on([runs, () => props.revoked === true], ([device, revoked]) => {
    if (revoked) device.forget();
  }));
  // The server noticed first: bring the names and sign-in states up to date.
  createEffect(on(() => state().gone, (gone) => { if (gone) void deviceDirectory(props.api).refresh(); }, { defer: true }));

  const [shown, setShown] = createSignal(!document.hidden);
  const watchVisibility = () => setShown(!document.hidden);
  document.addEventListener("visibilitychange", watchVisibility);
  onCleanup(() => document.removeEventListener("visibilitychange", watchVisibility));

  // Restore the server's DEBUG setting, then follow it while a window is open. Nothing is read while
  // the tab is hidden; coming back reads once, as the setting may have changed meanwhile.
  createEffect(on([runs, () => props.active !== false, () => props.revoked === true, shown], ([device, active, revoked, visible]) => {
    if (!active || revoked || !visible) return;
    void device.refreshDebug();
    const timer = setInterval(() => {
      if (device.state().debugUntil > Date.now()) void device.refreshDebug();
    }, DEBUG_POLL_MS);
    onCleanup(() => clearInterval(timer));
  }));

  createEffect(() => {
    if (props.active === false || !state().debugUntil) return;
    setNow(Date.now());
    const until = state().debugUntil;
    const timer = setInterval(() => {
      setNow(Date.now());
      if (Date.now() >= until) clearInterval(timer);
    }, 1000);
    onCleanup(() => clearInterval(timer));
  });

  const remaining = () => Math.max(0, Math.ceil((state().debugUntil - now()) / 1000));
  const clock = () => `${Math.floor(remaining() / 60)}:${String(remaining() % 60).padStart(2, "0")}`;
  const tr = (key: MessageKey, params?: Record<string, string | number>) => t(props.lang, key, params);
  const debugText = () => {
    const s = state();
    if (remaining() > 0) return tr(s.debugDelivered ? "debugSent" : "debugWaiting", { t: clock() });
    if (s.debugUntil) return tr("debugExpired");
    if (s.debugOffPending) return tr("debugOffPending");
    if (s.debugKnown) return tr("debugIdle");
    return s.debugQueryError ? "" : tr("debugChecking");
  };
  const kindName = (kind: Kind) => tr(`k.${kind}`);
  const blocked = () => dead() || !!state().running;
  const failureText = (f: Failure) => {
    if (f.code !== "server") return tr(f.code);
    if (f.apiCode === "rate_limited" && f.retryAfter) return tr("e.rate_limited_in", { n: f.retryAfter });
    const known = errorKey(f.apiCode);
    return known ? tr(known) : [f.message, tr("hint")].filter(Boolean).join(props.lang === "en" ? ". " : "。");
  };

  const submitNode = (event: SubmitEvent) => {
    event.preventDefault();
    if (!dead()) void runs().run("node", node().trim());
  };

  const Results = () => {
    const all = () => state().outcome?.results ?? [];
    const rows = () => all().filter((r) => !isTruncation(r));
    // Only columns that some result fills.
    const has = (pick: (r: ReturnType<typeof rows>[number]) => unknown) => rows().some((r) => !!pick(r) || pick(r) === 0);
    const cols = createMemo(() => ({
      node: has((r) => r.node),
      group: has((r) => r.group),
      protocol: has((r) => r.protocol),
      latency: has((r) => r.latencyMs),
      data: has((r) => r.bytes),
      speed: has((r) => r.bytes && r.durationMs),
      checked: has((r) => measuredAt(r)),
      reason: has((r) => r.reason),
    }));
    return (
      <>
      <Show when={all().length > rows().length}><p class="dg-note muted">{tr("truncated")}</p></Show>
      <div class="dg-table">
        <table>
          <thead>
            <tr>
              <Show when={cols().node}><th scope="col">{tr("c.node")}</th></Show>
              <Show when={cols().group}><th scope="col">{tr("c.group")}</th></Show>
              <Show when={cols().protocol}><th scope="col">{tr("c.protocol")}</th></Show>
              <th scope="col">{tr("c.status")}</th>
              <Show when={cols().latency}><th scope="col">{tr("c.latency")}</th></Show>
              <Show when={cols().speed}><th scope="col">{tr("c.speed")}</th></Show>
              <Show when={cols().data}><th scope="col">{tr("c.data")}</th></Show>
              <Show when={cols().checked}><th scope="col">{tr("c.checked")}</th></Show>
              <Show when={cols().reason}><th scope="col">{tr("c.reason")}</th></Show>
            </tr>
          </thead>
          <tbody>
            <For each={rows()}>
              {(r) => (
                <tr>
                  <Show when={cols().node}><td class="dg-long" data-label={tr("c.node")}>{r.node || "—"}</td></Show>
                  <Show when={cols().group}><td data-label={tr("c.group")}>{r.group || "—"}</td></Show>
                  <Show when={cols().protocol}><td data-label={tr("c.protocol")}>{r.protocol || "—"}</td></Show>
                  <td data-label={tr("c.status")} class={r.ok ? "dg-ok" : untested(r) ? "muted" : "dg-bad"}>{tr(r.ok ? "ok" : untested(r) ? "untested" : "fail")}</td>
                  <Show when={cols().latency}><td data-label={tr("c.latency")}>{r.latencyMs == null ? "—" : tr("ms", { n: Math.round(r.latencyMs) })}</td></Show>
                  <Show when={cols().speed}><td data-label={tr("c.speed")}>{r.bytes != null && r.durationMs ? `${size((r.bytes * 1000) / r.durationMs)}/s` : "—"}</td></Show>
                  <Show when={cols().data}><td data-label={tr("c.data")}>{r.bytes == null ? "—" : size(r.bytes)}</td></Show>
                  <Show when={cols().checked}><td data-label={tr("c.checked")}>{measuredAt(r) ? dateLong(measuredAt(r)!, props.lang, true) : "—"}</td></Show>
                  <Show when={cols().reason}><td class="dg-long" data-label={tr("c.reason")}>{probeReasonLabel(r.reason, props.lang) || "—"}</td></Show>
                </tr>
              )}
            </For>
          </tbody>
        </table>
      </div>
      </>
    );
  };

  return (
    <section class="dg" aria-labelledby={`${ids}-h`}>
      <div class="dg-head">
        <h3 id={`${ids}-h`}>{tr("panel")}<Show when={props.deviceName}><span class="muted"> · {props.deviceName}</span></Show></h3>
        <div class="dg-debug">
          <Show when={!dead()}>
            <span class={remaining() > 0 ? "dg-left" : "muted"} role="status" data-debug-state>{debugText()}</span>
          </Show>
          <button type="button" data-debug="on" disabled={dead() || state().debugBusy || remaining() > 0} onClick={() => void runs().setDebug(true)}>
            {tr("debugOn")}
          </button>
          <button type="button" data-debug="off" disabled={dead() || state().debugBusy} onClick={() => void runs().setDebug(false)}>
            {tr("debugOff")}
          </button>
        </div>
      </div>
      <Show when={!dead() && state().debugError}>
        <p class="error" role="alert">{tr("debugFail", { m: state().debugError })}</p>
      </Show>
      <Show when={!dead() && state().debugQueryError}>
        <p class="error" role="alert">{tr("debugQueryFail", { m: state().debugQueryError })}</p>
      </Show>

      <div class="dg-actions">
        <For each={KINDS.filter((kind) => kind !== "node")}>
          {(kind) => (
            <button type="button" data-kind={kind} disabled={blocked()} onClick={() => void runs().run(kind)}>{kindName(kind)}</button>
          )}
        </For>
        <form class="dg-node" onSubmit={submitNode}>
          <input
            type="text"
            list={`${ids}-nodes`}
            value={node()}
            placeholder={tr("nodeName")}
            aria-label={tr("nodeName")}
            autocomplete="off"
            spellcheck={false}
            onInput={(e) => setNode(e.currentTarget.value)}
          />
          <datalist id={`${ids}-nodes`}>
            <For each={state().nodes}>{(name) => <option value={name} />}</For>
          </datalist>
          <button type="submit" data-kind="node" disabled={blocked() || !node().trim()}>{tr("testNode")}</button>
        </form>
      </div>
      <p class="dg-note muted" role={dead() ? "status" : undefined}>{tr(dead() ? "revoked" : "manual")}</p>

      <div aria-live="polite" hidden={dead()}>
        <Show when={state().running}>
          {(kind) => <p class="dg-running"><span class="spin" aria-hidden="true" />{tr("running", { k: kindName(kind() as Kind) })}</p>}
        </Show>
        <Show when={state().outcome} fallback={<Show when={!state().running}><p class="muted">{tr("idle")}</p></Show>}>
          {(outcome) => (
            <>
              <p class="dg-result muted">
                {tr("result", {
                  k: [kindName(outcome().kind), outcome().node].filter(Boolean).join(" "),
                  t: dateLong(outcome().finishedAt, props.lang, true),
                })}
              </p>
              <Show when={outcome().failure} fallback={<Show when={outcome().results.length} fallback={<p class="muted">{tr("empty")}</p>}><Results /></Show>}>
                {(failure) => <p class="error" role="alert">{failureText(failure())}</p>}
              </Show>
            </>
          )}
        </Show>
      </div>
    </section>
  );
}
