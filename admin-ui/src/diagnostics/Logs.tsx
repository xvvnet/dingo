import { For, Show, createEffect, createSignal, on, onCleanup } from "solid-js";
import { ChevronLeft, ChevronRight, RefreshCw } from "lucide-solid";
import { DeviceIdCopy, DeviceIdentity, DeviceSelect, deviceDirectory } from "../devices";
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
import { deviceRuns } from "./runs";
import { LEVELS, readLogs, type LogEntry } from "./data";
import { t, type MessageKey } from "./i18n";
import { MODULES, codeLabel, moduleLabel, reasonLabel, resourceLabel, stageLabel } from "./names";

const PAGE_SIZES = [50, 100, 200] as const;
const AROUND = 5 * 60_000;

export function Logs(props: PageProps) {
  const [range, setRange] = createSignal<TimeRange>({ preset: "24h" });
  const [email, setEmail] = createSignal("");
  const [deviceId, setDeviceId] = createSignal("");
  const [level, setLevel] = createSignal("");
  const [moduleName, setModuleName] = createSignal("");
  const [limit, setLimit] = createSignal<number>(PAGE_SIZES[0]);
  const [offset, setOffset] = createSignal(0);

  const [rows, setRows] = createSignal<LogEntry[]>([]);
  const [total, setTotal] = createSignal(0);
  const [loaded, setLoaded] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  const [open, setOpen] = createSignal<LogEntry | null>(null);
  const tableCols = useVisibleColumns(5);

  const directory = deviceDirectory(props.api);
  const tr = (key: MessageKey, params?: Record<string, string | number>) => t(props.lang(), key, params);

  let ctrl: AbortController | null = null;
  let wasActive = false;

  const load = () => {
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

  const refilter = () => {
    setOffset(0);
    load();
  };

  // Navigation hands over email, deviceId, from and to (registered before the active effect).
  createEffect(on(props.params, (p) => {
    if (!Object.keys(p).length) return;
    setEmail(p.email ?? "");
    setDeviceId(p.deviceId ?? "");
    setLevel(p.level ?? "");
    // The server rejects other module names, so a stale link shows every module instead.
    setModuleName(MODULES.find((m) => m === p.module) ?? "");
    const next = parseRangeParams(p);
    if (next) setRange(next);
    setOffset(0);
    if (wasActive) load();
  }));

  createEffect(on(props.active, (active) => {
    wasActive = active;
    if (active) {
      void directory.refresh();
      load();
    } else {
      ctrl?.abort();
      setBusy(false);
    }
  }));

  onCleanup(() => {
    ctrl?.abort();
  });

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

  const field = (row: LogEntry, name: string) => row.extra.find(([key]) => key === name)?.[1] ?? "";
  const reason = (row: LogEntry) => field(row, "reason");
  // Fields this page knows by name; any other keeps the name and value it arrived with.
  const fieldLabel = (key: string) => (key === "count" || key === "resource" || key === "configRevision" ? tr(`f.${key}`) : key);
  const fieldValue = (key: string, value: string) => (key === "resource" ? resourceLabel(value, props.lang()) : value);
  // A group warning is about the member it was using, not about every member.
  const nodeKey = (row: LogEntry): MessageKey => (row.code === "group_unhealthy" ? "lg.member" : "lg.node");
  const names = (row: LogEntry) =>
    ([["lg.group", field(row, "group")], [nodeKey(row), field(row, "node")]] as const)
      .flatMap(([key, name]) => (name ? [`${tr(key)} ${name}`] : []))
      .join(" · ");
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
            onClick={() => {
              void directory.refresh();
              if (email() && deviceId()) void deviceRuns(props.api, email(), deviceId()).refreshDebug();
              load();
            }}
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
        <DeviceSelect
          api={props.api}
          lang={props.lang}
          active={props.active}
          email={email}
          value={deviceId}
          onChange={(next) => { setDeviceId(next); refilter(); }}
        />
        <select class="tr-sel" data-filter="level" aria-label={tr("lg.level")} value={level()} onChange={(e) => { setLevel(e.currentTarget.value); refilter(); }}>
          <option value="">{tr("lg.levels")}</option>
          <For each={LEVELS}>{(value) => <option value={value} selected={value === level()}>{value.toUpperCase()}</option>}</For>
        </select>
        <select class="tr-sel" data-filter="module" aria-label={tr("lg.module")} value={moduleName()} onChange={(e) => { setModuleName(e.currentTarget.value); refilter(); }}>
          <option value="">{tr("lg.modules")}</option>
          <For each={MODULES}>{(value) => <option value={value} selected={value === moduleName()}>{moduleLabel(value, props.lang())}</option>}</For>
        </select>
        <Show when={email() && deviceId()}>
          <button type="button" class="tr-btn" data-action="connections" onClick={() => { const w = plainWindow(range()); viewConnections(email(), deviceId(), w.from, w.to); }}>
            {tr("lg.conns")}
          </button>
        </Show>
      </div>
      <Show when={directory.failed()}><p class="error" role="alert">{tr("lg.devicesFail")}</p></Show>

      <Show when={email() && deviceId()} fallback={<p class="muted dg-pick">{tr("lg.pick")}</p>}>
        <div class="panel dg-host">
          <DeviceDiagnostics
            api={props.api}
            lang={props.lang()}
            active={props.active()}
            email={email()}
            deviceId={deviceId()}
            deviceName={directory.label(email(), deviceId(), props.lang()).name}
            revoked={directory.find(email(), deviceId())?.revoked}
          />
        </div>
      </Show>

      <section class="panel tr-panel-flush" aria-label={tr("lg.list")}>
        <div class="table-wrap tr-tbl-w" ref={tableCols.setRef}>
          <table class="tr-tbl tr-history lg-tbl" aria-busy={busy()}>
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
                                <DeviceIdentity api={props.api} lang={props.lang} email={row.email} deviceId={row.deviceId} go={props.go} />
                              </div>
                            </td>
                            <td class="tr-hide-sm">{moduleLabel(row.module, props.lang()) || "—"}</td>
                            <td class="lg-code" title={row.code}>
                              {codeLabel(row.module, row.code, props.lang()) || "—"}
                              <Show when={reason(row)}><span class="muted"> · {reasonLabel(reason(row), props.lang())}</span></Show>
                              <Show when={names(row)}><div class="lg-names">{names(row)}</div></Show>
                              <div class="tr-who tr-alt-sm">
                                <span>{row.email || "—"}</span>
                                <DeviceIdentity api={props.api} lang={props.lang} email={row.email} deviceId={row.deviceId} />
                              </div>
                            </td>
                          </tr>
                          <Show when={expanded()}>
                            <tr class="tr-det">
                              <td colSpan={tableCols.cols()}>
                                <dl class="tr-kv">
                                  <dt>{tr("lg.user")}</dt><dd>{row.email || "—"}</dd>
                                  <dt>{tr("lg.device")}</dt>
                                  <dd>
                                    <DeviceIdentity api={props.api} lang={props.lang} email={row.email} deviceId={row.deviceId} go={props.go} />
                                    <Show when={row.deviceId}>
                                      <div><DeviceIdCopy deviceId={row.deviceId} lang={props.lang} /></div>
                                    </Show>
                                  </dd>
                                  <dt>{tr("lg.time")}</dt><dd>{when(row.at, props.lang())}</dd>
                                  <dt>{tr("lg.module")}</dt><dd>{moduleLabel(row.module, props.lang()) || "—"}</dd>
                                  <dt>{tr("lg.code")}</dt>
                                  <dd>
                                    {codeLabel(row.module, row.code, props.lang()) || "—"}
                                    <Show when={codeLabel(row.module, row.code, props.lang()) !== row.code}> <span class="tr-mono muted">{row.code}</span></Show>
                                  </dd>
                                  <Show when={field(row, "group")}>
                                    <dt>{tr("lg.group")}</dt><dd>{field(row, "group")}</dd>
                                  </Show>
                                  <Show when={field(row, "node")}>
                                    <dt>{tr(nodeKey(row))}</dt>
                                    <dd>{field(row, "node")}</dd>
                                  </Show>
                                  <Show when={field(row, "stage")}>
                                    <dt>{tr("lg.stage")}</dt><dd>{stageLabel(field(row, "stage"), props.lang())}</dd>
                                  </Show>
                                  <Show when={reason(row)}>
                                    <dt>{tr("lg.reason")}</dt>
                                    <dd>
                                      {reasonLabel(reason(row), props.lang())}
                                      <Show when={reasonLabel(reason(row), props.lang()) !== reason(row)}> <span class="tr-mono muted">{reason(row)}</span></Show>
                                    </dd>
                                  </Show>
                                  <Show when={row.connectionId}><dt>{tr("lg.connectionId")}</dt><dd class="tr-mono">{row.connectionId}</dd></Show>
                                  <For each={row.extra.filter(([key]) => !["reason", "stage", "node", "group"].includes(key))}>{([key, value]) => <><dt>{fieldLabel(key)}</dt><dd>{fieldValue(key, value)}</dd></>}</For>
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
