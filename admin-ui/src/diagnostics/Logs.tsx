import { For, Show, createEffect, createMemo, createSignal, on, onCleanup } from "solid-js";
import { ChevronLeft, ChevronRight, RefreshCw, Search } from "lucide-solid";
import { qs } from "../format";
import type { PageProps } from "../shared";
import { ErrorState, Spinner } from "../traffic/components/Badges";
import { RangeControl } from "../traffic/components/RangeControl";
import { useVisibleColumns } from "../traffic/components/useVisibleColumns";
import { errMessage, formatNum, isAbortError, when } from "../traffic/format";
import { NO_FILTERS } from "../traffic/connLogic";
import { t as tt } from "../traffic/i18n";
import { parseRangeParams, plainWindow } from "../traffic/timeRange";
import type { TimeRange } from "../traffic/types";
import "../traffic/traffic.css";
import { DeviceDiagnostics } from "./DeviceDiagnostics";
import { LEVELS, deviceKey, deviceLabels, readLogs, readNamedDevices, type LogEntry, type NamedDevice } from "./data";
import { t, type MessageKey } from "./i18n";

const PAGE_SIZES = [50, 100, 200] as const;
const AROUND = 5 * 60_000;

export function Logs(props: PageProps) {
  const [range, setRange] = createSignal<TimeRange>({ preset: "24h" });
  const [email, setEmail] = createSignal("");
  const [deviceId, setDeviceId] = createSignal("");
  const [level, setLevel] = createSignal("");
  const [moduleInput, setModuleInput] = createSignal("");
  const [moduleName, setModuleName] = createSignal("");
  const [limit, setLimit] = createSignal<number>(PAGE_SIZES[0]);
  const [offset, setOffset] = createSignal(0);

  const [rows, setRows] = createSignal<LogEntry[]>([]);
  const [total, setTotal] = createSignal(0);
  const [loaded, setLoaded] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  const [open, setOpen] = createSignal<LogEntry | null>(null);
  const [devices, setDevices] = createSignal<NamedDevice[]>([]);
  const [devicesFailed, setDevicesFailed] = createSignal(false);
  const tableCols = useVisibleColumns(5);

  const tr = (key: MessageKey, params?: Record<string, string | number>) => t(props.lang(), key, params);

  let ctrl: AbortController | null = null;
  let deviceCtrl: AbortController | null = null;
  let debounce: ReturnType<typeof setTimeout> | undefined;
  let wasActive = false;

  const applyModule = () => {
    clearTimeout(debounce);
    debounce = undefined;
    if (moduleInput().trim() === moduleName()) return false;
    setModuleName(moduleInput().trim());
    setOffset(0);
    return true;
  };

  const load = () => {
    if (debounce !== undefined) applyModule();
    ctrl?.abort();
    const ac = (ctrl = new AbortController());
    const w = plainWindow(range());
    setBusy(true);
    setError("");
    props.api
      .get<unknown>(
        "/logs" + qs({ email: email(), deviceId: deviceId(), from: w.from, to: w.to, level: level(), module: moduleName(), limit: limit(), offset: offset() }),
        ac.signal,
      )
      .then((body) => {
        if (ac.signal.aborted) return;
        const res = readLogs(body);
        setBusy(false);
        setLoaded(true);
        setTotal(res.total);
        setRows(res.logs);
        setOpen(null);
        if (offset() > 0 && offset() >= res.total) {
          setOffset(Math.max(0, Math.floor((res.total - 1) / limit()) * limit()));
          load();
        }
      })
      .catch((e: unknown) => {
        if (ac.signal.aborted || isAbortError(e)) return;
        setBusy(false);
        setError(errMessage(e, props.lang()));
      });
  };

  // Names and models only decorate the list: their failure never hides the logs.
  const loadDevices = () => {
    deviceCtrl?.abort();
    const ac = (deviceCtrl = new AbortController());
    props.api
      .get<unknown>("/devices", ac.signal)
      .then((body) => {
        if (ac.signal.aborted) return;
        setDevices(readNamedDevices(body));
        setDevicesFailed(false);
      })
      .catch((e: unknown) => {
        if (!ac.signal.aborted && !isAbortError(e)) setDevicesFailed(true);
      });
  };

  const refilter = () => {
    setOffset(0);
    load();
  };

  // Navigation hands over email, deviceId, from and to (registered before the active effect).
  createEffect(on(props.params, (p) => {
    if (!Object.keys(p).length) return;
    clearTimeout(debounce);
    debounce = undefined;
    setEmail(p.email ?? "");
    setDeviceId(p.deviceId ?? "");
    setLevel(p.level ?? "");
    setModuleName(p.module ?? "");
    setModuleInput(p.module ?? "");
    const next = parseRangeParams(p);
    if (next) setRange(next);
    setOffset(0);
    if (wasActive) load();
  }));

  createEffect(on(props.active, (active) => {
    wasActive = active;
    if (active) {
      loadDevices();
      load();
    } else {
      if (debounce !== undefined) applyModule();
      ctrl?.abort();
      deviceCtrl?.abort();
      setBusy(false);
    }
  }));

  onCleanup(() => {
    clearTimeout(debounce);
    ctrl?.abort();
    deviceCtrl?.abort();
  });

  const labels = createMemo(() => deviceLabels(devices(), props.lang()));
  const label = (user: string, id: string) => labels().get(deviceKey(user, id)) ?? tr("lg.unknown");
  const userDevices = createMemo(() => devices().filter((d) => d.email === email()));
  const selected = createMemo(() => userDevices().find((d) => d.deviceId === deviceId()));
  const unknownUser = () => !!email() && !props.users().some((u) => u.email === email());

  const viewConnections = (user: string, id: string, from: number, to: number, connectionId = "") =>
    // NO_FILTERS clears every condition left over on the Connections page. Entries from older
    // clients have no connection id and are looked up by time alone.
    props.go("connections", { ...NO_FILTERS, email: user, deviceId: id, connectionId, from: String(from), to: String(to) });

  const diagnose = (row: LogEntry, event: MouseEvent) => {
    setEmail(row.email);
    setDeviceId(row.deviceId);
    refilter();
    (event.currentTarget as HTMLElement).closest(".page")?.scrollIntoView?.({ block: "start" });
  };

  const levelClass = (value: string) => (value === "error" ? "bad" : value === "warn" ? "warn" : "");

  return (
    <section class="page tr-page" aria-labelledby="lg-h">
      <header class="page-header tr-head">
        <h1 id="lg-h">{tr("lg.title")}</h1>
        <Show when={loaded()}><span class="tr-sub muted">{tr("lg.count", { n: formatNum(total(), props.lang()) })}</span></Show>
        <Show when={busy()}><span class="tr-busy-dot"><Spinner /></span></Show>
        <span class="tr-sp" />
        <div class="tr-ctl">
          <RangeControl range={range} lang={props.lang} active={props.active} onChange={(next) => { setRange(next); refilter(); }} />
          <button
            type="button"
            class="tr-btn tr-btn-icon tr-btn-ghost"
            aria-label={tt(props.lang(), "refresh")}
            title={tt(props.lang(), "refresh")}
            onClick={() => { loadDevices(); load(); }}
          >
            <RefreshCw size={15} aria-hidden="true" />
          </button>
        </div>
      </header>

      <div class="toolbar tr-filters" role="search">
        <select class="tr-sel" data-filter="user" aria-label={tr("lg.user")} value={email()} onChange={(e) => { setEmail(e.currentTarget.value); setDeviceId(""); refilter(); }}>
          <option value="">{tt(props.lang(), "all.users")}</option>
          <For each={props.users()}>{(u) => <option value={u.email} selected={u.email === email()}>{u.email}</option>}</For>
          <Show when={unknownUser()}><option value={email()} selected>{email()}</option></Show>
        </select>
        <select class="tr-sel" data-filter="device" aria-label={tr("lg.device")} disabled={!email()} value={deviceId()} onChange={(e) => { setDeviceId(e.currentTarget.value); refilter(); }}>
          <option value="">{tt(props.lang(), "all.devices")}</option>
          <For each={userDevices()}>
            {(d) => (
              <option value={d.deviceId} selected={d.deviceId === deviceId()}>
                {label(d.email, d.deviceId)}{d.revoked ? tt(props.lang(), "sfx.revoked") : ""}
              </option>
            )}
          </For>
          <Show when={deviceId() && !selected()}><option value={deviceId()} selected>{tr("lg.unknown")}</option></Show>
        </select>
        <select class="tr-sel" data-filter="level" aria-label={tr("lg.level")} value={level()} onChange={(e) => { setLevel(e.currentTarget.value); refilter(); }}>
          <option value="">{tr("lg.levels")}</option>
          <For each={LEVELS}>{(value) => <option value={value} selected={value === level()}>{value.toUpperCase()}</option>}</For>
        </select>
        <label class="tr-search">
          <Search size={14} aria-hidden="true" />
          <input
            class="tr-field"
            type="search"
            data-filter="module"
            placeholder={tr("lg.module")}
            aria-label={tr("lg.module")}
            autocomplete="off"
            spellcheck={false}
            value={moduleInput()}
            onInput={(e) => {
              setModuleInput(e.currentTarget.value);
              clearTimeout(debounce);
              debounce = setTimeout(() => { if (applyModule()) load(); }, 280);
            }}
            onKeyDown={(e) => { if (e.key === "Enter" && applyModule()) load(); }}
          />
        </label>
        <Show when={email() && deviceId()}>
          <button type="button" class="tr-btn" data-action="connections" onClick={() => { const w = plainWindow(range()); viewConnections(email(), deviceId(), w.from, w.to); }}>
            {tr("lg.conns")}
          </button>
        </Show>
      </div>
      <Show when={devicesFailed()}><p class="error" role="alert">{tr("lg.devicesFail")}</p></Show>

      <Show when={email() && deviceId()} fallback={<p class="muted dg-pick">{tr("lg.pick")}</p>}>
        <div class="panel dg-host">
          <DeviceDiagnostics
            api={props.api}
            lang={props.lang()}
            active={props.active()}
            email={email()}
            deviceId={deviceId()}
            deviceName={label(email(), deviceId())}
            revoked={selected()?.revoked}
          />
        </div>
      </Show>

      <section class="panel tr-panel-flush" aria-label={tr("lg.list")}>
        <div class="table-wrap tr-tbl-w" ref={tableCols.setRef}>
          <table class="tr-tbl tr-history" aria-busy={busy()}>
            <caption class="tr-vh">{tr("lg.list")}</caption>
            <colgroup>
              <col class="tr-col-time" />
              <col class="tr-col-state" />
              <col class="tr-hide-sm" />
              <col class="tr-hide-sm" />
              <col />
            </colgroup>
            <thead>
              <tr>
                <th scope="col">{tr("lg.time")}</th>
                <th scope="col">{tr("lg.level")}</th>
                <th scope="col" class="tr-hide-sm">{tr("lg.user")} / {tr("lg.device")}</th>
                <th scope="col" class="tr-hide-sm">{tr("lg.module")}</th>
                <th scope="col">{tr("lg.code")}</th>
              </tr>
            </thead>
            <tbody>
              <Show when={!error()} fallback={<tr><td colSpan={tableCols.cols()}><ErrorState message={error()} lang={props.lang} onRetry={load} /></td></tr>}>
                <Show when={loaded()} fallback={<tr><td colSpan={tableCols.cols()}><div class="tr-state"><Spinner /></div></td></tr>}>
                  <For each={rows()} fallback={<tr><td colSpan={tableCols.cols()}><div class="tr-state"><span>{tr("lg.empty")}</span></div></td></tr>}>
                    {(row) => {
                      const expanded = () => open() === row;
                      const toggle = () => setOpen(expanded() ? null : row);
                      return (
                        <>
                          <tr
                            class="tr-row"
                            tabIndex={0}
                            aria-expanded={expanded()}
                            onClick={toggle}
                            onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } }}
                          >
                            <td>{when(row.at, props.lang())}</td>
                            <td><span class={`badge ${levelClass(row.level)}`}>{row.level.toUpperCase() || "—"}</span></td>
                            <td class="tr-hide-sm">
                              <div class="tr-who">
                                <span title={row.email}>{row.email || "—"}</span>
                                <span>{label(row.email, row.deviceId)}</span>
                              </div>
                            </td>
                            <td class="tr-hide-sm">{row.module || "—"}</td>
                            <td class="tr-mono" title={row.code}>{row.code || "—"}</td>
                          </tr>
                          <Show when={expanded()}>
                            <tr class="tr-det">
                              <td colSpan={tableCols.cols()}>
                                <dl class="tr-kv">
                                  <dt>{tr("lg.user")}</dt><dd>{row.email || "—"}</dd>
                                  <dt>{tr("lg.device")}</dt><dd>{label(row.email, row.deviceId)}</dd>
                                  <dt>{tr("lg.time")}</dt><dd>{when(row.at, props.lang())}</dd>
                                  <dt>{tr("lg.module")}</dt><dd>{row.module || "—"}</dd>
                                  <dt>{tr("lg.code")}</dt><dd class="tr-mono">{row.code || "—"}</dd>
                                  <Show when={row.connectionId}><dt>{tr("lg.connectionId")}</dt><dd class="tr-mono">{row.connectionId}</dd></Show>
                                  <For each={row.extra}>{([key, value]) => <><dt>{key}</dt><dd>{value}</dd></>}</For>
                                </dl>
                                <Show when={row.email && row.deviceId}>
                                  <div class="tr-det-acts">
                                    <button type="button" class="tr-btn" data-action="around" onClick={() => viewConnections(row.email, row.deviceId, Math.max(0, row.at - AROUND), row.at + AROUND, row.connectionId)}>
                                      {tr("lg.around")}
                                    </button>
                                    <button type="button" class="tr-btn" data-action="diagnose" onClick={(e) => diagnose(row, e)}>{tr("lg.diagnose")}</button>
                                  </div>
                                </Show>
                              </td>
                            </tr>
                          </Show>
                        </>
                      );
                    }}
                  </For>
                </Show>
              </Show>
            </tbody>
          </table>
        </div>
        <div class="tr-pager">
          <span>
            <Show when={!error() && total()}>
              {tt(props.lang(), "cx.pageInfo", {
                a: formatNum(offset() + 1, props.lang()),
                b: formatNum(offset() + rows().length, props.lang()),
                t: formatNum(total(), props.lang()),
              })}
            </Show>
          </span>
          <span class="tr-sp" />
          <select class="tr-sel" aria-label={tt(props.lang(), "cx.perPageAria")} value={String(limit())} onChange={(e) => { setLimit(Number(e.currentTarget.value)); refilter(); }}>
            <For each={PAGE_SIZES}>{(n) => <option value={String(n)}>{tt(props.lang(), "cx.perPage", { n })}</option>}</For>
          </select>
          <button type="button" class="tr-btn tr-btn-icon" aria-label={tt(props.lang(), "cx.prev")} disabled={!!error() || offset() <= 0} onClick={() => { setOffset(Math.max(0, offset() - limit())); load(); }}>
            <ChevronLeft size={14} aria-hidden="true" />
          </button>
          <button type="button" class="tr-btn tr-btn-icon" aria-label={tt(props.lang(), "cx.next")} disabled={!!error() || !rows().length || offset() + rows().length >= total()} onClick={() => { setOffset(offset() + limit()); load(); }}>
            <ChevronRight size={14} aria-hidden="true" />
          </button>
        </div>
      </section>
    </section>
  );
}
