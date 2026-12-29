import { For, Show, createEffect, createMemo, createSignal, on, onCleanup, onMount } from "solid-js";
import { History, Pause, Play, Search, X } from "lucide-solid";
import type { PageProps } from "../shared";
import { ApplyBadge, FlowStatusBadge, OnlineBadge, Spinner } from "./components/Badges";
import { useVisibleColumns } from "./components/useVisibleColumns";
import { DeviceIdCopy, DeviceIdentity, deviceDirectory, deviceKey } from "../devices";
import {
  ago,
  dateLong,
  distinct,
  dur,
  errMessage,
  formatBytes,
  formatNum,
  hms,
  isAbortError,
  latencyText,
  networkText,
  qs,
  revText,
  textOrDash,
  when,
} from "./format";
import { t, type MsgKey } from "./i18n";
import {
  compareLiveDevices,
  compareLiveFlows,
  flowKey,
  matchesLiveDevice,
  matchesLiveFlow,
  type DeviceFilter,
  type FlowSort,
} from "./liveLogic";
import {
  FLOW_STATUS_KEYS,
  isDeviceVpnState,
  readLive,
  type LiveDevice,
  type LiveFlowWithDevice,
  type LiveResponse,
} from "./types";

const POLL_MS = 2500;
const TIMEOUT_MS = 8000;
const MAX_DEV = 200;
const MAX_FLOWS = 300;
const LATENCY_THRESHOLDS = [100, 300, 1000] as const;

function sameStringList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function Live(props: PageProps) {
  const [queryRaw, setQueryRaw] = createSignal("");
  const [email, setEmail] = createSignal("");
  const [selectedDev, setSelectedDev] = createSignal("");
  /** Whose `selectedDev` it is: one device ID can be signed in to several accounts. */
  const [selectedDevEmail, setSelectedDevEmail] = createSignal("");
  const [devStatus, setDevStatus] = createSignal<DeviceFilter>("");
  const [flowStatus, setFlowStatus] = createSignal("");
  const [network, setNetwork] = createSignal("");
  const [policy, setPolicy] = createSignal("");
  const [outbound, setOutbound] = createSignal("");
  const [minLatency, setMinLatency] = createSignal("");
  const [sort, setSort] = createSignal<FlowSort>("new");
  const [paused, setPaused] = createSignal(false);
  const [openFlows, setOpenFlows] = createSignal<ReadonlySet<string>>(new Set());

  const [devices, setDevices] = createSignal<LiveDevice[] | null>(null);
  const [updatedAt, setUpdatedAt] = createSignal(0);
  const [error, setError] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);

  const devCols = useVisibleColumns(9);
  const flowCols = useVisibleColumns(9);

  let rootEl: HTMLElement | undefined;
  let seq = 0;
  let fails = 0;
  let ctrl: AbortController | null = null;
  let pollTimer: ReturnType<typeof setTimeout> | undefined;
  let timeoutTimer: ReturnType<typeof setTimeout> | undefined;

  const query = createMemo(() => queryRaw().trim().toLowerCase());
  const directory = deviceDirectory(props.api);
  const deviceText = (d: LiveDevice) => directory.label(d.email, d.deviceId, props.lang()).text;

  const canRun = () => props.active() && !paused() && !document.hidden;

  const clearTimers = () => {
    if (pollTimer !== undefined) {
      clearTimeout(pollTimer);
      pollTimer = undefined;
    }
    if (timeoutTimer !== undefined) {
      clearTimeout(timeoutTimer);
      timeoutTimer = undefined;
    }
  };

  const stop = () => {
    clearTimers();
    seq += 1;
    if (ctrl) {
      ctrl.abort();
      ctrl = null;
    }
    setBusy(false);
  };

  const scheduleNext = (ms: number) => {
    if (pollTimer !== undefined) clearTimeout(pollTimer);
    pollTimer = canRun() ? setTimeout(poll, ms) : undefined;
  };

  const restoreFocusIfLost = (key: string | null) => {
    if (!key || !rootEl) return;
    queueMicrotask(() => {
      if (!rootEl) return;
      const active = document.activeElement;
      if (active && rootEl.contains(active) && active.getAttribute("data-k") === key) return;
      const target = rootEl.querySelector<HTMLElement>(`[data-k="${CSS.escape(key)}"]`);
      target?.focus({ preventScroll: true });
    });
  };

  const poll = () => {
    if (pollTimer !== undefined) {
      clearTimeout(pollTimer);
      pollTimer = undefined;
    }
    if (!canRun()) return;
    if (ctrl) ctrl.abort();
    if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);

    const my = ++seq;
    const ac = new AbortController();
    ctrl = ac;
    let timedOut = false;
    timeoutTimer = setTimeout(() => {
      if (my === seq) {
        timedOut = true;
        ac.abort();
      }
    }, TIMEOUT_MS);
    setBusy(devices() === null);

    props.api
      .get<LiveResponse>(`/live${qs({ watch: 1 })}`, ac.signal)
      .then(
        (res) => {
          if (my !== seq) return;
          if (timeoutTimer !== undefined) {
            clearTimeout(timeoutTimer);
            timeoutTimer = undefined;
          }
          ctrl = null;
          setBusy(false);
          const activeKey =
            rootEl && document.activeElement && rootEl.contains(document.activeElement)
              ? document.activeElement.getAttribute("data-k")
              : null;
          const nextDevs = readLive(res);
          setDevices(nextDevs);
          setUpdatedAt(Date.now());
          setError(null);
          fails = 0;
          restoreFocusIfLost(activeKey);
          scheduleNext(POLL_MS);
        },
        (e: unknown) => {
          if (my !== seq || (!timedOut && isAbortError(e))) return;
          if (timeoutTimer !== undefined) {
            clearTimeout(timeoutTimer);
            timeoutTimer = undefined;
          }
          ctrl = null;
          setBusy(false);
          fails += 1;
          setError(timedOut ? t(props.lang(), "err.net") : errMessage(e, props.lang()));
          scheduleNext(Math.min(POLL_MS * Math.pow(2, fails), 15_000));
        },
      );
  };

  // Apply navigation params (e.g. from Users view -> Live with { email } or { email, deviceId }).
  createEffect(() => {
    const p = props.params();
    if (!p || Object.keys(p).length === 0) return;
    if ("email" in p) setEmail(p.email || "");
    if ("deviceId" in p) {
      setSelectedDev(p.deviceId || "");
      setSelectedDevEmail(p.email || "");
      // A leftover search or filter must not hide the device that was asked for.
      setQueryRaw("");
      setDevStatus("");
      setFlowStatus("");
      setNetwork("");
      setPolicy("");
      setOutbound("");
      setMinLatency("");
    } else if ("email" in p) setSelectedDev("");
  });

  // Keep poll's reads (especially devices) out of the effect's dependencies.
  // A successful response schedules the next tick, never an immediate fetch.
  const syncPolling = () => {
    if (canRun()) poll();
    else stop();
  };
  createEffect(on([props.active, paused], syncPolling));
  createEffect(on(props.active, (active) => { if (active) void directory.refresh(); }));

  onMount(() => {
    document.addEventListener("visibilitychange", syncPolling);
    onCleanup(() => {
      document.removeEventListener("visibilitychange", syncPolling);
      stop();
    });
  });

  const summary = createMemo(() => {
    const list = devices() ?? [];
    let online = 0;
    let applied = 0;
    let pending = 0;
    let failed = 0;
    let tcp = 0;
    let partial = false;
    const allFlows: LiveFlowWithDevice[] = [];
    for (const d of list) {
      if (d.online) {
        online += 1;
        tcp += d.activeTcp;
      }
      if (d.apply === "applied") applied += 1;
      else if (d.apply === "pending") pending += 1;
      else if (d.apply === "failed") failed += 1;
      if (d.partial) partial = true;
      for (const f of d.flows) {
        allFlows.push({ ...f, device: d });
      }
    }
    return {
      totalDevices: list.length,
      online,
      applied,
      pending,
      failed,
      tcp,
      partial,
      allFlows,
    };
  });

  // Stabilized distinct option arrays so open selects aren't reset on poll ticks.
  const policyOptions = createMemo(
    () => {
      const vals = distinct(summary().allFlows.map((f) => f.policy));
      const cur = policy();
      if (cur && !vals.includes(cur)) vals.push(cur);
      return vals;
    },
    [] as string[],
    { equals: sameStringList },
  );

  const outboundOptions = createMemo(
    () => {
      const vals = distinct(summary().allFlows.map((f) => f.outbound));
      const cur = outbound();
      if (cur && !vals.includes(cur)) vals.push(cur);
      return vals;
    },
    [] as string[],
    { equals: sameStringList },
  );

  const filteredDevices = createMemo(() => {
    const list = devices() ?? [];
    const criteria = {
      email: email(),
      devStatus: devStatus(),
      query: query(),
      deviceText,
    };
    return list.filter((d) => matchesLiveDevice(d, criteria)).sort(compareLiveDevices);
  });

  const visibleDevices = createMemo(() => filteredDevices().slice(0, MAX_DEV));

  const filteredFlows = createMemo(() => {
    const criteria = {
      email: email(),
      selectedDev: selectedDev(),
      selectedDevEmail: selectedDevEmail(),
      deviceText,
      flowStatus: flowStatus(),
      network: network(),
      policy: policy(),
      outbound: outbound(),
      minLatency: minLatency() ? Number(minLatency()) : 0,
      query: query(),
    };
    const s = sort();
    return summary()
      .allFlows.filter((f) => matchesLiveFlow(f, criteria))
      .sort((a, b) => compareLiveFlows(a, b, s));
  });

  const visibleFlows = createMemo(() => filteredFlows().slice(0, MAX_FLOWS));

  // Prune expanded flow keys that are no longer visible in the current slice.
  createEffect(() => {
    const vis = visibleFlows();
    const cur = openFlows();
    if (cur.size === 0) return;
    const present = new Set(vis.map(flowKey));
    let changed = false;
    const next = new Set<string>();
    for (const k of cur) {
      if (present.has(k)) next.add(k);
      else changed = true;
    }
    if (changed) setOpenFlows(next);
  });

  const toggleFlow = (k: string) => {
    setOpenFlows((prev) => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
  };

  const selectedDeviceObj = createMemo(() => {
    const id = selectedDev();
    if (!id) return null;
    const email = selectedDevEmail();
    return (devices() ?? []).find((d) => d.deviceId === id && (!email || d.email === email)) ?? null;
  });

  const hasUnknownEmail = createMemo(() => {
    const cur = email();
    return Boolean(cur && !props.users().some((u) => u.email === cur));
  });

  const statusTone = () => (paused() ? "off" : error() ? "warn" : "ok");

  return (
    <section class="page tr-page" ref={rootEl} aria-labelledby="tr-h-lv">
      <header class="page-header tr-head">
        <h1 id="tr-h-lv">{t(props.lang(), "nav.live")}</h1>
        <span
          class="tr-live"
          classList={{
            "tr-live-off": statusTone() === "off",
            "tr-live-warn": statusTone() === "warn",
          }}
          role="status"
        >
          <i aria-hidden="true" />
          <span>
            {t(props.lang(), paused() ? "lv.paused" : error() ? "lv.lost" : "ov.live")}
          </span>
        </span>
        <Show when={updatedAt() > 0}>
          <span class="tr-sub muted">
            {t(props.lang(), "ov.updated", { t: hms(new Date(updatedAt())) })}
          </span>
        </Show>
        <Show when={busy()}>
          <span class="tr-busy-dot">
            <Spinner />
          </span>
        </Show>
        <span class="tr-sp" />
        <button
          type="button"
          class="tr-btn"
          onClick={() => setPaused((p) => !p)}
        >
          <Show when={paused()} fallback={<Pause size={13} aria-hidden="true" />}>
            <Play size={13} aria-hidden="true" />
          </Show>
          <span>{t(props.lang(), paused() ? "lv.resume" : "lv.pause")}</span>
        </button>
      </header>

      <Show when={error()}>
        {(msg) => (
          <div class="tr-errbar" role="alert">
            <span>{t(props.lang(), "lv.err", { m: msg() })}</span>
            <button type="button" class="tr-btn" onClick={poll}>
              {t(props.lang(), "retry")}
            </button>
          </div>
        )}
      </Show>

      <section class="panel tr-panel-flush" aria-label={t(props.lang(), "nav.live")}>
        <div class="tr-stats">
          <div class="tr-stat">
            <span class="tr-stat-k">{t(props.lang(), "lv.sOnline")}</span>
            <b>
              {formatNum(summary().online, props.lang())} / {formatNum(summary().totalDevices, props.lang())}
            </b>
          </div>
          <div class="tr-stat" title={t(props.lang(), "lv.sAppliedT")}>
            <span class="tr-stat-k">
              <i class="tr-dot-ok" aria-hidden="true" />
              <span>{t(props.lang(), "lv.sApplied")}</span>
            </span>
            <b>{formatNum(summary().applied, props.lang())}</b>
          </div>
          <div class="tr-stat" title={t(props.lang(), "lv.sPendingT")}>
            <span class="tr-stat-k">
              <i class="tr-dot-up" aria-hidden="true" />
              <span>{t(props.lang(), "lv.sPending")}</span>
            </span>
            <b>{formatNum(summary().pending, props.lang())}</b>
          </div>
          <div class="tr-stat" title={t(props.lang(), "lv.sFailedT")}>
            <span class="tr-stat-k">
              <i class="tr-dot-bad" aria-hidden="true" />
              <span>{t(props.lang(), "lv.sFailed")}</span>
            </span>
            <b>{formatNum(summary().failed, props.lang())}</b>
          </div>
          <div class="tr-stat">
            <span class="tr-stat-k">{t(props.lang(), "lv.sTcp")}</span>
            <b>{formatNum(summary().tcp, props.lang())}</b>
          </div>
          <div class="tr-stat">
            <span class="tr-stat-k">{t(props.lang(), "lv.sFlows")}</span>
            <b>{formatNum(summary().allFlows.length, props.lang())}</b>
          </div>
        </div>
      </section>

      <div class="toolbar tr-filters tr-filters-gap" role="search">
        <label class="tr-search">
          <Search size={14} aria-hidden="true" />
          <input
            class="tr-field"
            type="search"
            placeholder={t(props.lang(), "lv.search")}
            aria-label={t(props.lang(), "lv.searchAria")}
            autocomplete="off"
            spellcheck={false}
            value={queryRaw()}
            onInput={(e) => setQueryRaw(e.currentTarget.value)}
          />
        </label>
        <select
          class="tr-sel"
          aria-label={t(props.lang(), "f.user")}
          value={email()}
          onChange={(e) => {
            setEmail(e.currentTarget.value);
            setSelectedDev("");
          }}
        >
          <option value="">{t(props.lang(), "all.users")}</option>
          <For each={props.users()}>
            {(u) => (
              <option value={u.email}>
                {u.email}
                {u.disabled ? t(props.lang(), "sfx.disabled") : ""}
              </option>
            )}
          </For>
          <Show when={hasUnknownEmail()}>
            <option value={email()}>{email()}</option>
          </Show>
        </select>
      </div>

      <div class="tr-stack">
        {/* Devices panel */}
        <section class="panel tr-panel-flush" aria-label={t(props.lang(), "lv.devices")}>
          <div class="tr-ph">
            <h2>{t(props.lang(), "lv.devices")}</h2>
            <Show when={devices() !== null}>
              <span class="muted">
                {filteredDevices().length === summary().totalDevices
                  ? formatNum(summary().totalDevices, props.lang())
                  : `${formatNum(filteredDevices().length, props.lang())} / ${formatNum(summary().totalDevices, props.lang())}`}
              </span>
            </Show>
            <span class="tr-sp" />
            <select
              class="tr-sel"
              aria-label={t(props.lang(), "lv.devFilterAria")}
              value={devStatus()}
              onChange={(e) => setDevStatus(e.currentTarget.value as DeviceFilter)}
            >
              <option value="">{t(props.lang(), "lv.dAll")}</option>
              <option value="online">{t(props.lang(), "lv.dOnline")}</option>
              <option value="offline">{t(props.lang(), "lv.dOffline")}</option>
              <option value="applied">{t(props.lang(), "lv.dApplied")}</option>
              <option value="pending">{t(props.lang(), "lv.dPending")}</option>
              <option value="failed">{t(props.lang(), "lv.dFailed")}</option>
            </select>
          </div>

          <div class="table-wrap tr-tbl-w" ref={devCols.setRef}>
            <table class="tr-tbl tr-wr1">
              <caption class="tr-vh">{t(props.lang(), "lv.devList")}</caption>
              <colgroup>
                <col />
                <col class="tr-col-state" />
                <col class="tr-hide-sm tr-hide-md tr-col-vpn" />
                <col class="tr-col-revision" />
                <col class="tr-col-deploy" />
                <col class="tr-hide-sm tr-col-tcp" />
                <col class="tr-hide-sm tr-hide-m2 tr-col-counter" />
                <col class="tr-hide-sm tr-hide-m2 tr-col-counter" />
                <col class="tr-hide-sm tr-hide-md tr-col-last" />
              </colgroup>
              <thead>
                <tr>
                  <th scope="col">{t(props.lang(), "lv.cDevice")}</th>
                  <th scope="col">{t(props.lang(), "lv.cOnline")}</th>
                  <th scope="col" class="tr-hide-sm tr-hide-md">{t(props.lang(), "lv.cState")}</th>
                  <th scope="col">{t(props.lang(), "lv.cRev")}</th>
                  <th scope="col">{t(props.lang(), "lv.cDeploy")}</th>
                  <th scope="col" class="tr-hide-sm tr-num">{t(props.lang(), "lv.cTcp")}</th>
                  <th scope="col" class="tr-hide-sm tr-hide-m2 tr-num">{t(props.lang(), "cx.up")}</th>
                  <th scope="col" class="tr-hide-sm tr-hide-m2 tr-num">{t(props.lang(), "cx.down")}</th>
                  <th scope="col" class="tr-hide-sm tr-hide-md">{t(props.lang(), "lv.cSeen")}</th>
                </tr>
              </thead>
              <tbody>
                <Show
                  when={devices() !== null}
                  fallback={
                    <tr>
                      <td colSpan={devCols.cols()}>
                        <div class="tr-state">
                          <Spinner />
                        </div>
                      </td>
                    </tr>
                  }
                >
                  <For
                    each={visibleDevices()}
                    fallback={
                      <tr>
                        <td colSpan={devCols.cols()}>
                          <div class="tr-state">
                            {t(props.lang(), summary().totalDevices > 0 ? "lv.noDevMatch" : "lv.noDev")}
                          </div>
                        </td>
                      </tr>
                    }
                  >
                    {(d) => {
                      const picked = () => selectedDev() === d.deviceId && (!selectedDevEmail() || selectedDevEmail() === d.email);
                      const key = `d|${deviceKey(d.email, d.deviceId)}`;
                      const vpnLabel = () => {
                        if (!d.online) return "—";
                        return isDeviceVpnState(d.state)
                          ? t(props.lang(), `ds.${d.state}` as MsgKey)
                          : textOrDash(d.state);
                      };
                      const rev = () => revText(d.revision, d.target, props.lang());
                      return (
                        <tr classList={{ "tr-dim": !d.online }}>
                          <td>
                            <div class="tr-who">
                              <DeviceIdentity
                                api={props.api}
                                lang={props.lang}
                                email={d.email}
                                deviceId={d.deviceId}
                                go={props.go}
                                focusKey={`o|${key}`}
                              />
                              <button
                                type="button"
                                class="tr-cellbtn"
                                data-k={key}
                                aria-pressed={picked()}
                                title={t(props.lang(), picked() ? "lv.unpickDev" : "lv.pickDev")}
                                onClick={() => {
                                  setSelectedDevEmail(d.email);
                                  setSelectedDev(picked() ? "" : d.deviceId);
                                }}
                              >
                                {d.email || "—"}
                              </button>
                              <Show when={d.partial}>
                                <span class="tr-mono" title={t(props.lang(), "lv.partialT")}>
                                  {t(props.lang(), "lv.partial")}
                                </span>
                              </Show>
                            </div>
                          </td>
                          <td>
                            <OnlineBadge online={d.online} lang={props.lang} xsDot />
                          </td>
                          <td class="tr-hide-sm tr-hide-md" classList={{ "tr-off": !d.online }}>
                            {vpnLabel()}
                          </td>
                          <td class="tr-mono" title={t(props.lang(), "us.rev", { n: rev() })}>
                            {rev()}
                          </td>
                          <td>
                            <ApplyBadge apply={d.apply} failure={d.failure} lang={props.lang} xsDot />
                          </td>
                          <td class="tr-hide-sm tr-num" classList={{ "tr-off": !d.online }}>
                            {d.online ? formatNum(d.activeTcp, props.lang()) : "—"}
                          </td>
                          <td class="tr-hide-sm tr-hide-m2 tr-num" title={t(props.lang(), "lv.counters")}>
                            {formatBytes(d.uploaded)}
                          </td>
                          <td class="tr-hide-sm tr-hide-m2 tr-num" title={t(props.lang(), "lv.counters")}>
                            {formatBytes(d.downloaded)}
                          </td>
                          <td
                            class="tr-hide-sm tr-hide-md muted"
                            title={d.lastSeenAt ? dateLong(d.lastSeenAt, props.lang(), true) : ""}
                          >
                            {ago(d.lastSeenAt, props.lang())}
                          </td>
                        </tr>
                      );
                    }}
                  </For>
                  <Show when={filteredDevices().length > MAX_DEV}>
                    <tr>
                      <td colSpan={devCols.cols()} class="muted">
                        {t(props.lang(), "lv.shown", { n: MAX_DEV })}
                      </td>
                    </tr>
                  </Show>
                </Show>
              </tbody>
            </table>
          </div>
        </section>

        {/* Active flows panel */}
        <section class="panel tr-panel-flush" aria-label={t(props.lang(), "lv.flows")}>
          <div class="tr-ph">
            <h2>{t(props.lang(), "lv.flows")}</h2>
            <Show when={devices() !== null}>
              <span class="muted">
                {filteredFlows().length === summary().allFlows.length
                  ? formatNum(summary().allFlows.length, props.lang())
                  : `${formatNum(filteredFlows().length, props.lang())} / ${formatNum(summary().allFlows.length, props.lang())}`}
              </span>
            </Show>
            <Show when={selectedDev()}>
              {(devId) => {
                const label = () => {
                  const dev = selectedDeviceObj();
                  const owner = dev?.email || selectedDevEmail();
                  const name = directory.label(owner, devId(), props.lang()).name;
                  return owner ? `${owner} · ${name}` : name;
                };
                return (
                  <button
                    type="button"
                    class="tr-chip"
                    onClick={() => setSelectedDev("")}
                  >
                    <span>{label()}</span>
                    <i aria-hidden="true">
                      <X size={11} />
                    </i>
                    <span class="tr-vh">{t(props.lang(), "lv.clearDev")}</span>
                  </button>
                );
              }}
            </Show>
          </div>

          <div class="tr-fbar">
            <select
              class="tr-sel"
              aria-label={t(props.lang(), "cx.statusAria")}
              value={flowStatus()}
              onChange={(e) => setFlowStatus(e.currentTarget.value)}
            >
              <option value="">{t(props.lang(), "cx.allStatus")}</option>
              <For each={FLOW_STATUS_KEYS}>
                {(k) => <option value={k}>{t(props.lang(), `fs.${k}` as MsgKey)}</option>}
              </For>
            </select>

            <select
              class="tr-sel"
              aria-label={t(props.lang(), "cx.networkAria")}
              value={network()}
              onChange={(e) => setNetwork(e.currentTarget.value)}
            >
              <option value="">{t(props.lang(), "cx.allNet")}</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>

            <select
              class="tr-sel"
              aria-label={t(props.lang(), "lv.fPolicyAria")}
              value={policy()}
              onChange={(e) => setPolicy(e.currentTarget.value)}
            >
              <option value="">{t(props.lang(), "lv.fPolicy")}</option>
              <For each={policyOptions()}>
                {(v) => <option value={v}>{v}</option>}
              </For>
            </select>

            <select
              class="tr-sel"
              aria-label={t(props.lang(), "lv.fOutAria")}
              value={outbound()}
              onChange={(e) => setOutbound(e.currentTarget.value)}
            >
              <option value="">{t(props.lang(), "lv.fOut")}</option>
              <For each={outboundOptions()}>
                {(v) => <option value={v}>{v}</option>}
              </For>
            </select>

            <select
              class="tr-sel"
              aria-label={t(props.lang(), "lv.fLatAria")}
              value={minLatency()}
              onChange={(e) => setMinLatency(e.currentTarget.value)}
            >
              <option value="">{t(props.lang(), "lv.fLat")}</option>
              <For each={LATENCY_THRESHOLDS}>
                {(ms) => <option value={String(ms)}>{t(props.lang(), "lv.fLatN", { n: ms })}</option>}
              </For>
            </select>

            <select
              class="tr-sel"
              aria-label={t(props.lang(), "lv.sort")}
              value={sort()}
              onChange={(e) => setSort(e.currentTarget.value as FlowSort)}
            >
              <option value="new">{t(props.lang(), "lv.sNew")}</option>
              <option value="traffic">{t(props.lang(), "lv.sTraffic")}</option>
              <option value="latency">{t(props.lang(), "lv.sLat")}</option>
            </select>
          </div>

          <div class="table-wrap tr-tbl-w" ref={flowCols.setRef}>
            <table class="tr-tbl tr-wr">
              <caption class="tr-vh">{t(props.lang(), "lv.flowList")}</caption>
              <colgroup>
                <col class="tr-hide-xs tr-hide-m2 tr-col-start" />
                <col />
                <col class="tr-hide-sm tr-col-user" />
                <col class="tr-hide-sm tr-hide-m2 tr-col-policy" />
                <col class="tr-hide-xs tr-col-outbound" />
                <col class="tr-col-state" />
                <col class="tr-hide-sm tr-hide-md tr-col-latency" />
                <col class="tr-col-bytes" />
                <col class="tr-col-bytes" />
              </colgroup>
              <thead>
                <tr>
                  <th scope="col" class="tr-hide-xs tr-hide-m2">{t(props.lang(), "lv.cStart")}</th>
                  <th scope="col">{t(props.lang(), "lv.cDomain")}</th>
                  <th scope="col" class="tr-hide-sm">{t(props.lang(), "cx.user")}</th>
                  <th scope="col" class="tr-hide-sm tr-hide-m2">{t(props.lang(), "lv.cRule")}</th>
                  <th scope="col" class="tr-hide-xs">{t(props.lang(), "lv.cOut")}</th>
                  <th scope="col">{t(props.lang(), "cx.status")}</th>
                  <th scope="col" class="tr-hide-sm tr-hide-md tr-num">{t(props.lang(), "cx.latency")}</th>
                  <th scope="col" class="tr-num">{t(props.lang(), "cx.up")}</th>
                  <th scope="col" class="tr-num">{t(props.lang(), "cx.down")}</th>
                </tr>
              </thead>
              <tbody>
                <Show
                  when={devices() !== null}
                  fallback={
                    <tr>
                      <td colSpan={flowCols.cols()}>
                        <div class="tr-state">
                          <Spinner />
                        </div>
                      </td>
                    </tr>
                  }
                >
                  <For
                    each={visibleFlows()}
                    fallback={
                      <tr>
                        <td colSpan={flowCols.cols()}>
                          <div class="tr-state">
                            <span>
                              {t(
                                props.lang(),
                                summary().allFlows.length > 0 ? "lv.noFlowsMatch" : "lv.noFlows",
                              )}
                            </span>
                            <Show when={summary().allFlows.length === 0}>
                              <span class="muted">{t(props.lang(), "lv.noFlowsHint")}</span>
                            </Show>
                          </div>
                        </td>
                      </tr>
                    }
                  >
                    {(f, i) => {
                      const k = flowKey(f);
                      const isOpen = () => openFlows().has(k);
                      const detId = () => `tr-lv-d-${i()}`;
                      const span = () =>
                        f.endedAt
                          ? f.endedAt - f.startedAt
                          : f.startedAt
                            ? Date.now() - f.startedAt
                            : 0;
                      const sep = () => (props.lang() === "en" ? "   " : "　");
                      return (
                        <>
                          <tr
                            class="tr-row"
                            tabIndex={0}
                            data-k={k}
                            aria-expanded={isOpen()}
                            aria-controls={isOpen() ? detId() : undefined}
                            onClick={() => toggleFlow(k)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                toggleFlow(k);
                              }
                            }}
                          >
                            <td
                              class="tr-hide-xs tr-hide-m2"
                              title={f.startedAt ? dateLong(f.startedAt, props.lang(), true) : ""}
                            >
                              {when(f.startedAt, props.lang())}
                            </td>
                            <td class="tr-mono" title={f.domain}>
                              {f.domain || "—"}
                            </td>
                            <td class="tr-hide-sm">
                              <div class="tr-who">
                                <span title={f.device.email}>{f.device.email || "—"}</span>
                                <DeviceIdentity
                                  api={props.api}
                                  lang={props.lang}
                                  email={f.device.email}
                                  deviceId={f.device.deviceId}
                                  go={props.go}
                                  focusKey={`o|${k}`}
                                />
                              </div>
                            </td>
                            <td class="tr-hide-sm tr-hide-m2">
                              <div class="tr-two">
                                <span title={f.rule}>{textOrDash(f.rule)}</span>
                                <span class="tr-sm" title={f.policy}>
                                  {textOrDash(f.policy)}
                                </span>
                              </div>
                            </td>
                            <td class="tr-hide-xs">
                              <div class="tr-two">
                                <span title={f.outbound}>{textOrDash(f.outbound)}</span>
                                <Show when={f.network}>
                                  <span class="tr-sm">{networkText(f.network)}</span>
                                </Show>
                              </div>
                            </td>
                            <td>
                              <FlowStatusBadge status={f.status} lang={props.lang} xsDot />
                            </td>
                            <td
                              class="tr-hide-sm tr-hide-md tr-num"
                              classList={{ "tr-na": f.latency == null }}
                            >
                              {latencyText(f.latency, props.lang())}
                            </td>
                            <td class="tr-num">{formatBytes(f.uploaded)}</td>
                            <td class="tr-num">{formatBytes(f.downloaded)}</td>
                          </tr>
                          <Show when={isOpen()}>
                            <tr class="tr-det" id={detId()}>
                              <td colSpan={flowCols.cols()}>
                                <dl class="tr-kv">
                                  <dt>{t(props.lang(), "cx.domain")}</dt>
                                  <dd class="tr-mono">{f.domain || "—"}</dd>
                                  <dt>{t(props.lang(), "cx.user")}</dt>
                                  <dd>{f.device.email || "—"}</dd>
                                  <dt>{t(props.lang(), "kv.device")}</dt>
                                  <dd>
                                    <DeviceIdentity api={props.api} lang={props.lang} email={f.device.email} deviceId={f.device.deviceId} go={props.go} />
                                    <div><DeviceIdCopy deviceId={f.device.deviceId} lang={props.lang} /></div>
                                  </dd>
                                  <dt>{t(props.lang(), "kv.rule")}</dt>
                                  <dd>{textOrDash(f.rule)}</dd>
                                  <dt>{t(props.lang(), "kv.policy")}</dt>
                                  <dd>{textOrDash(f.policy)}</dd>
                                  <dt>{t(props.lang(), "kv.outbound")}</dt>
                                  <dd>{textOrDash(f.outbound)}</dd>
                                  <dt>{t(props.lang(), "kv.network")}</dt>
                                  <dd>{textOrDash(networkText(f.network))}</dd>
                                  <dt>{t(props.lang(), "kv.status")}</dt>
                                  <dd>
                                    {f.status ? t(props.lang(), `fs.${f.status}` as MsgKey) : "—"}
                                  </dd>
                                  <dt>{t(props.lang(), "kv.latency")}</dt>
                                  <dd>{latencyText(f.latency, props.lang())}</dd>
                                  <dt>{t(props.lang(), "kv.start")}</dt>
                                  <dd>
                                    {f.startedAt ? dateLong(f.startedAt, props.lang(), true) : "—"}
                                  </dd>
                                  <dt>{t(props.lang(), "kv.dur")}</dt>
                                  <dd>
                                    {f.endedAt
                                      ? dur(span(), props.lang())
                                      : span()
                                        ? `${dur(span(), props.lang())} · ${t(props.lang(), "ongoing")}`
                                        : "—"}
                                  </dd>
                                  <dt>{t(props.lang(), "kv.count")}</dt>
                                  <dd>{f.count ? formatNum(f.count, props.lang()) : "—"}</dd>
                                  <dt>{t(props.lang(), "ov.traffic")}</dt>
                                  <dd>
                                    {`↑ ${formatBytes(f.uploaded)}${sep()}↓ ${formatBytes(f.downloaded)}`}
                                  </dd>
                                </dl>
                                <div class="tr-det-acts">
                                  <button
                                    type="button"
                                    class="tr-btn"
                                    onClick={() =>
                                      props.go("connections", {
                                        domain: f.domain,
                                        route: "",
                                        rule: "",
                                        policy: "",
                                        outbound: "",
                                        status: "",
                                        network: "",
                                        email: f.device.email,
                                        deviceId: f.device.deviceId,
                                        range: "24h",
                                      })
                                    }
                                  >
                                    <History size={13} aria-hidden="true" />
                                    <span>{t(props.lang(), "lv.history")}</span>
                                  </button>
                                </div>
                              </td>
                            </tr>
                          </Show>
                        </>
                      );
                    }}
                  </For>
                </Show>
              </tbody>
            </table>
          </div>

          <Show when={filteredFlows().length > MAX_FLOWS || summary().partial}>
            <div class="tr-more">
              {filteredFlows().length > MAX_FLOWS
                ? t(props.lang(), "lv.shown", { n: MAX_FLOWS })
                : t(props.lang(), "lv.partialNote")}
            </div>
          </Show>
        </section>
      </div>
    </section>
  );
}
