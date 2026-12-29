import { For, Show, createEffect, createMemo, createSignal, on, onCleanup } from "solid-js";
import { ChevronLeft, ChevronRight, ListFilter, RefreshCw, Search } from "lucide-solid";
import type { PageProps } from "../shared";
import { ErrorState, FlowStatusBadge, RouteView, Spinner, Tag } from "./components/Badges";
import { DeviceIdCopy, DeviceIdentity, DeviceSelect, deviceDirectory } from "../devices";
import { RangeControl } from "./components/RangeControl";
import { useVisibleColumns } from "./components/useVisibleColumns";
import {
  dateLong,
  dur,
  errMessage,
  formatBytes,
  formatNum,
  isAbortError,
  latencyText,
  networkText,
  qs,
  textOrDash,
  when,
} from "./format";
import { t, type MsgKey } from "./i18n";
import { parseRangeParams, plainWindow } from "./timeRange";
import {
  FLOW_STATUS_KEYS,
  arr,
  isFlowStatus,
  isNetworkKind,
  n0,
  str,
  type ConnectionRecord,
  type ConnectionsResponse,
  type TimeRange,
} from "./types";

const PAGE_SIZES = [50, 100, 200] as const;
const SKELETON_ROWS = [0, 1, 2, 3, 4, 5, 6, 7] as const;
const COL_CLASSES = [
  "tr-hide-xs",
  "",
  "tr-hide-sm",
  "tr-hide-sm tr-hide-m2",
  "",
  "tr-hide-sm tr-hide-md tr-num",
  "tr-hide-sm tr-hide-md tr-num",
  "tr-num",
  "tr-num",
] as const;

export function Connections(props: PageProps) {
  const [range, setRange] = createSignal<TimeRange>({ preset: "24h" });
  const [domainInput, setDomainInput] = createSignal("");
  const [routeInput, setRouteInput] = createSignal("");
  const [ruleInput, setRuleInput] = createSignal("");
  const [policyInput, setPolicyInput] = createSignal("");
  const [outboundInput, setOutboundInput] = createSignal("");

  const [domain, setDomain] = createSignal("");
  const [route, setRoute] = createSignal("");
  const [rule, setRule] = createSignal("");
  const [policy, setPolicy] = createSignal("");
  const [outbound, setOutbound] = createSignal("");

  const [email, setEmail] = createSignal("");
  const [deviceId, setDeviceId] = createSignal("");
  const [status, setStatus] = createSignal("");
  const [network, setNetwork] = createSignal("");
  const [moreOpen, setMoreOpen] = createSignal(false);

  const [limit, setLimit] = createSignal(50);
  const [offset, setOffset] = createSignal(0);
  const [total, setTotal] = createSignal(0);
  const [rows, setRows] = createSignal<ConnectionRecord[]>([]);
  const [openRows, setOpenRows] = createSignal<ReadonlySet<string>>(new Set());

  const [loaded, setLoaded] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  const tableCols = useVisibleColumns(9);

  let seq = 0;
  let ctrl: AbortController | null = null;
  let debounceTimer: ReturnType<typeof setTimeout> | undefined;
  let wasActive = false;

  const cancelDebounce = () => {
    if (debounceTimer !== undefined) {
      clearTimeout(debounceTimer);
      debounceTimer = undefined;
    }
  };

  const abortInflight = () => {
    seq += 1;
    if (ctrl) {
      ctrl.abort();
      ctrl = null;
    }
  };

  const extraCount = createMemo(
    () => [status(), network(), rule(), policy(), outbound()].filter(Boolean).length,
  );

  const anyFilter = createMemo(() =>
    Boolean(domain() || route() || email() || deviceId() || extraCount() > 0),
  );

  const load = () => {
    // A route change or a control click can happen before the debounce fires.
    if (debounceTimer !== undefined) applyTextFilters();
    const my = ++seq;
    if (ctrl) ctrl.abort();
    const ac = new AbortController();
    ctrl = ac;
    const w = plainWindow(range());
    setBusy(true);
    setError(null);

    props.api
      .get<ConnectionsResponse>(
        `/connections${qs({
          from: w.from,
          to: w.to,
          email: email(),
          deviceId: deviceId(),
          domain: domain(),
          route: route(),
          status: status(),
          network: network(),
          rule: rule(),
          policy: policy(),
          outbound: outbound(),
          limit: limit(),
          offset: offset(),
        })}`,
        ac.signal,
      )
      .then(
        (res) => {
          if (my !== seq) return;
          ctrl = null;
          setBusy(false);
          const nextTotal = n0(res?.total);
          const nextRows = arr<ConnectionRecord>(res?.connections);
          setLoaded(true);
          setTotal(nextTotal);
          setRows(nextRows);
          setOpenRows(new Set<string>());
          if (offset() > 0 && offset() >= nextTotal) {
            const clamped = Math.max(0, Math.floor((nextTotal - 1) / limit()) * limit());
            setOffset(clamped);
            load();
          }
        },
        (e: unknown) => {
          if (my !== seq || isAbortError(e)) return;
          ctrl = null;
          setBusy(false);
          setError(errMessage(e, props.lang()));
        },
      );
  };

  const applyTextFilters = () => {
    cancelDebounce();
    setDomain(domainInput().trim());
    setRoute(routeInput().trim());
    setRule(ruleInput().trim());
    setPolicy(policyInput().trim());
    setOutbound(outboundInput().trim());
    setOffset(0);
  };

  const flushTextRefilter = () => {
    applyTextFilters();
    load();
  };

  const scheduleTextRefilter = () => {
    cancelDebounce();
    debounceTimer = setTimeout(() => {
      debounceTimer = undefined;
      flushTextRefilter();
    }, 280);
  };

  const onSearchKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Enter") {
      e.preventDefault();
      flushTextRefilter();
    }
  };

  const clearAllFilters = () => {
    cancelDebounce();
    setDomainInput("");
    setRouteInput("");
    setRuleInput("");
    setPolicyInput("");
    setOutboundInput("");
    setDomain("");
    setRoute("");
    setRule("");
    setPolicy("");
    setOutbound("");
    setEmail("");
    setDeviceId("");
    setStatus("");
    setNetwork("");
    setOffset(0);
    load();
  };

  // Apply navigation params (registered before active effect so single-batch nav loads once).
  createEffect(on(props.params, (p) => {
    if (!p || Object.keys(p).length === 0) return;
    cancelDebounce();
    if ("domain" in p) {
      const v = p.domain || "";
      setDomain(v);
      setDomainInput(v);
    }
    if ("route" in p) {
      const v = p.route || "";
      setRoute(v);
      setRouteInput(v);
    }
    if ("rule" in p) {
      const v = p.rule || "";
      setRule(v);
      setRuleInput(v);
    }
    if ("policy" in p) {
      const v = p.policy || "";
      setPolicy(v);
      setPolicyInput(v);
    }
    if ("outbound" in p) {
      const v = p.outbound || "";
      setOutbound(v);
      setOutboundInput(v);
    }
    if ("status" in p) setStatus(p.status || "");
    if ("network" in p) setNetwork(p.network || "");
    if ("email" in p) setEmail(p.email || "");
    if ("deviceId" in p) setDeviceId(p.deviceId || "");
    else if ("email" in p) setDeviceId("");

    const parsedRange = parseRangeParams(p);
    if (parsedRange) setRange(parsedRange);

    if ([p.status, p.network, p.rule, p.policy, p.outbound].some(Boolean)) {
      setMoreOpen(true);
    }
    setOffset(0);
    if (wasActive) {
      load();
    }
  }));

  createEffect(on(props.active, (active) => {
    wasActive = active;
    if (active) {
      void deviceDirectory(props.api).refresh();
      load();
    }
    else {
      if (debounceTimer !== undefined) applyTextFilters();
      abortInflight();
    }
  }));

  onCleanup(() => {
    cancelDebounce();
    abortInflight();
  });

  const rowKey = (c: ConnectionRecord, i: number) =>
    `${c.deviceId}|${c.startedAt}|${c.domain}|${offset() + i}`;

  const toggleRow = (k: string) => {
    setOpenRows((prev) => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
  };

  const hasUnknownEmail = createMemo(() => {
    const cur = email();
    return Boolean(cur && !props.users().some((u) => u.email === cur));
  });

  const pageInfo = createMemo(() => {
    if (error() || !total()) return "";
    const from = offset() + 1;
    const to = offset() + rows().length;
    return t(props.lang(), "cx.pageInfo", {
      a: formatNum(from, props.lang()),
      b: formatNum(to, props.lang()),
      t: formatNum(total(), props.lang()),
    });
  });

  const prevDisabled = () => Boolean(error()) || offset() <= 0;
  const nextDisabled = () => Boolean(error()) || offset() + rows().length >= total() || rows().length === 0;

  return (
    <section class="page tr-page" aria-labelledby="tr-h-cx">
      <header class="page-header tr-head">
        <h1 id="tr-h-cx">{t(props.lang(), "nav.connections")}</h1>
        <Tag text={t(props.lang(), "ov.sampled")} title={t(props.lang(), "ov.sampledTitle")} />
        <Show when={loaded()}>
          <span class="tr-sub muted">
            {t(props.lang(), "cx.count", { n: formatNum(total(), props.lang()) })}
          </span>
        </Show>
        <Show when={busy()}>
          <span class="tr-busy-dot">
            <Spinner />
          </span>
        </Show>
        <span class="tr-sp" />
        <div class="tr-ctl">
          <RangeControl
            range={range}
            lang={props.lang}
            active={props.active}
            onChange={(next) => {
              setRange(next);
              setOffset(0);
              load();
            }}
          />
          <button
            type="button"
            class="tr-btn tr-btn-icon tr-btn-ghost"
            aria-label={t(props.lang(), "refresh")}
            title={t(props.lang(), "refresh")}
            onClick={load}
          >
            <RefreshCw size={15} aria-hidden="true" />
          </button>
        </div>
      </header>

      <div class="toolbar tr-filters" role="search">
        <label class="tr-search">
          <Search size={14} aria-hidden="true" />
          <input
            class="tr-field"
            type="search"
            placeholder={t(props.lang(), "cx.domainPh")}
            aria-label={t(props.lang(), "cx.domainAria")}
            autocomplete="off"
            spellcheck={false}
            value={domainInput()}
            onKeyDown={onSearchKeyDown}
            onInput={(e) => {
              setDomainInput(e.currentTarget.value);
              scheduleTextRefilter();
            }}
          />
        </label>

        <label class="tr-search">
          <Search size={14} aria-hidden="true" />
          <input
            class="tr-field"
            type="search"
            placeholder={t(props.lang(), "cx.routePh")}
            aria-label={t(props.lang(), "cx.routeAria")}
            autocomplete="off"
            spellcheck={false}
            value={routeInput()}
            onKeyDown={onSearchKeyDown}
            onInput={(e) => {
              setRouteInput(e.currentTarget.value);
              scheduleTextRefilter();
            }}
          />
        </label>

        <select
          class="tr-sel"
          aria-label={t(props.lang(), "f.user")}
          value={email()}
          onChange={(e) => {
            setEmail(e.currentTarget.value);
            setDeviceId("");
            setOffset(0);
            load();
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

        <DeviceSelect
          api={props.api}
          lang={props.lang}
          active={props.active}
          email={email}
          value={deviceId}
          onChange={(next) => {
            setDeviceId(next);
            setOffset(0);
            load();
          }}
        />

        <button
          type="button"
          class="tr-btn"
          aria-expanded={moreOpen()}
          onClick={() => setMoreOpen((v) => !v)}
        >
          <ListFilter size={13} aria-hidden="true" />
          <span>{t(props.lang(), "cx.more")}</span>
          <Show when={extraCount() > 0}>
            <span class="tr-tag">{extraCount()}</span>
          </Show>
        </button>
      </div>

      <Show when={moreOpen()}>
        <div
          class="toolbar tr-filters"
          role="group"
          aria-label={t(props.lang(), "cx.morePanel")}
        >
          <select
            class="tr-sel"
            aria-label={t(props.lang(), "cx.statusAria")}
            value={status()}
            onChange={(e) => {
              setStatus(e.currentTarget.value);
              setOffset(0);
              load();
            }}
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
            onChange={(e) => {
              setNetwork(e.currentTarget.value);
              setOffset(0);
              load();
            }}
          >
            <option value="">{t(props.lang(), "cx.allNet")}</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>

          <label class="tr-search">
            <Search size={14} aria-hidden="true" />
            <input
              class="tr-field"
              type="search"
              placeholder={t(props.lang(), "cx.rulePh")}
              aria-label={t(props.lang(), "cx.ruleAria")}
              autocomplete="off"
              spellcheck={false}
              value={ruleInput()}
              onKeyDown={onSearchKeyDown}
              onInput={(e) => {
                setRuleInput(e.currentTarget.value);
                scheduleTextRefilter();
              }}
            />
          </label>

          <label class="tr-search">
            <Search size={14} aria-hidden="true" />
            <input
              class="tr-field"
              type="search"
              placeholder={t(props.lang(), "cx.policyPh")}
              aria-label={t(props.lang(), "cx.policyAria")}
              autocomplete="off"
              spellcheck={false}
              value={policyInput()}
              onKeyDown={onSearchKeyDown}
              onInput={(e) => {
                setPolicyInput(e.currentTarget.value);
                scheduleTextRefilter();
              }}
            />
          </label>

          <label class="tr-search">
            <Search size={14} aria-hidden="true" />
            <input
              class="tr-field"
              type="search"
              placeholder={t(props.lang(), "cx.outboundPh")}
              aria-label={t(props.lang(), "cx.outboundAria")}
              autocomplete="off"
              spellcheck={false}
              value={outboundInput()}
              onKeyDown={onSearchKeyDown}
              onInput={(e) => {
                setOutboundInput(e.currentTarget.value);
                scheduleTextRefilter();
              }}
            />
          </label>
        </div>
      </Show>

      <section class="panel tr-panel-flush" aria-label={t(props.lang(), "cx.list")}>
        <div class="table-wrap tr-tbl-w" ref={tableCols.setRef}>
          <table class="tr-tbl tr-history" aria-busy={busy() ? "true" : undefined}>
            <caption class="tr-vh">{t(props.lang(), "cx.caption")}</caption>
            <colgroup>
              <col class="tr-col-time tr-hide-xs" />
              <col />
              <col class="tr-hide-sm tr-col-route" />
              <col class="tr-hide-sm tr-hide-m2 tr-col-user" />
              <col class="tr-col-state" />
              <col class="tr-hide-sm tr-hide-md tr-col-latency" />
              <col class="tr-hide-sm tr-hide-md tr-col-duration" />
              <col class="tr-col-bytes" />
              <col class="tr-col-bytes" />
            </colgroup>
            <thead>
              <tr>
                <th scope="col" class="tr-hide-xs">{t(props.lang(), "cx.time")}</th>
                <th scope="col">{t(props.lang(), "cx.domain")}</th>
                <th scope="col" class="tr-hide-sm">{t(props.lang(), "cx.route")}</th>
                <th scope="col" class="tr-hide-sm tr-hide-m2">{t(props.lang(), "cx.user")}</th>
                <th scope="col">{t(props.lang(), "cx.status")}</th>
                <th scope="col" class="tr-hide-sm tr-hide-md tr-num">{t(props.lang(), "cx.latency")}</th>
                <th scope="col" class="tr-hide-sm tr-hide-md tr-num">{t(props.lang(), "cx.dur")}</th>
                <th scope="col" class="tr-num">{t(props.lang(), "cx.up")}</th>
                <th scope="col" class="tr-num">{t(props.lang(), "cx.down")}</th>
              </tr>
            </thead>
            <tbody>
              <Show
                when={!error()}
                fallback={
                  <tr>
                    <td colSpan={tableCols.cols()}>
                      <ErrorState message={error()!} lang={props.lang} onRetry={load} />
                    </td>
                  </tr>
                }
              >
                <Show
                  when={loaded()}
                  fallback={
                    <For each={SKELETON_ROWS}>
                      {(rowIdx) => (
                        <tr>
                          <For each={COL_CLASSES}>
                            {(cls, colIdx) => (
                              <td class={cls || undefined}>
                                <span
                                  class="tr-sk"
                                  style={{
                                    width: `${colIdx() === 1 ? 70 - rowIdx * 3 : 60}%`,
                                  }}
                                />
                              </td>
                            )}
                          </For>
                        </tr>
                      )}
                    </For>
                  }
                >
                  <For
                    each={rows()}
                    fallback={
                      <tr>
                        <td colSpan={tableCols.cols()}>
                          <div class="tr-state">
                            <span>
                              {t(props.lang(), anyFilter() ? "cx.noMatch" : "cx.empty")}
                            </span>
                            <Show when={anyFilter()}>
                              <button type="button" class="tr-btn" onClick={clearAllFilters}>
                                {t(props.lang(), "cx.clear")}
                              </button>
                            </Show>
                          </div>
                        </td>
                      </tr>
                    }
                  >
                    {(c, i) => {
                      const k = rowKey(c, i());
                      const isOpen = () => openRows().has(k);
                      const detId = () => `tr-cx-d-${i()}`;
                      const fst = isFlowStatus(c.status) ? c.status : "";
                      const net = isNetworkKind(c.network) ? c.network : "";
                      const lat =
                        typeof c.latencyMs === "number" && Number.isFinite(c.latencyMs) && c.latencyMs >= 0
                          ? c.latencyMs
                          : null;
                      const routeParts = arr<unknown>(c.route).map(String);
                      const sep = () => (props.lang() === "en" ? "   " : "　");
                      const endedText = () => {
                        if (!c.endedAt) return t(props.lang(), "ongoing");
                        const d = dur(c.endedAt - c.startedAt, props.lang());
                        return props.lang() === "en"
                          ? `${dateLong(c.endedAt, props.lang(), true)} (${d})`
                          : `${dateLong(c.endedAt, props.lang(), true)}（${d}）`;
                      };

                      return (
                        <>
                          <tr
                            class="tr-row"
                            tabIndex={0}
                            aria-expanded={isOpen()}
                            aria-controls={isOpen() ? detId() : undefined}
                            onClick={() => toggleRow(k)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                toggleRow(k);
                              }
                            }}
                          >
                            <td class="tr-hide-xs" title={dateLong(c.startedAt, props.lang(), true)}>
                              {when(c.startedAt, props.lang())}
                            </td>
                            <td class="tr-mono" title={c.domain || ""}>
                              {c.domain || "—"}
                            </td>
                            <td class="tr-hide-sm">
                              <RouteView route={c.route} />
                            </td>
                            <td class="tr-hide-sm tr-hide-m2">
                              <div class="tr-who">
                                <span title={c.email || ""}>{c.email || "—"}</span>
                                <DeviceIdentity api={props.api} lang={props.lang} email={c.email} deviceId={c.deviceId} go={props.go} />
                              </div>
                            </td>
                            <td>
                              <FlowStatusBadge status={fst} lang={props.lang} xsDot />
                            </td>
                            <td
                              class="tr-hide-sm tr-hide-md tr-num"
                              classList={{ "tr-na": lat == null }}
                            >
                              {latencyText(lat, props.lang())}
                            </td>
                            <td class="tr-hide-sm tr-hide-md tr-num muted">
                              {c.endedAt
                                ? dur(c.endedAt - c.startedAt, props.lang())
                                : t(props.lang(), "ongoing")}
                            </td>
                            <td class="tr-num">{formatBytes(c.uploaded)}</td>
                            <td class="tr-num">{formatBytes(c.downloaded)}</td>
                          </tr>
                          <Show when={isOpen()}>
                            <tr class="tr-det" id={detId()}>
                              <td colSpan={tableCols.cols()}>
                                <dl class="tr-kv">
                                  <dt>{t(props.lang(), "cx.domain")}</dt>
                                  <dd class="tr-mono">{c.domain || "—"}</dd>
                                  <dt>{t(props.lang(), "cx.route")}</dt>
                                  <dd>{routeParts.length ? routeParts.join(" → ") : "—"}</dd>
                                  <dt>{t(props.lang(), "kv.rule")}</dt>
                                  <dd>{textOrDash(str(c.rule))}</dd>
                                  <dt>{t(props.lang(), "kv.policy")}</dt>
                                  <dd>{textOrDash(str(c.policy))}</dd>
                                  <dt>{t(props.lang(), "kv.outbound")}</dt>
                                  <dd>{textOrDash(str(c.outbound))}</dd>
                                  <dt>{t(props.lang(), "kv.network")}</dt>
                                  <dd>{textOrDash(networkText(net))}</dd>
                                  <dt>{t(props.lang(), "kv.status")}</dt>
                                  <dd>{fst ? t(props.lang(), `fs.${fst}` as MsgKey) : "—"}</dd>
                                  <dt>{t(props.lang(), "kv.latency")}</dt>
                                  <dd>{latencyText(lat, props.lang())}</dd>
                                  <dt>{t(props.lang(), "cx.user")}</dt>
                                  <dd>{c.email || "—"}</dd>
                                  <dt>{t(props.lang(), "kv.device")}</dt>
                                  <dd>
                                    <DeviceIdentity api={props.api} lang={props.lang} email={c.email} deviceId={c.deviceId} go={props.go} />
                                    <Show when={c.deviceId}>
                                      <div><DeviceIdCopy deviceId={c.deviceId} lang={props.lang} /></div>
                                    </Show>
                                  </dd>
                                  <dt>{t(props.lang(), "kv.start")}</dt>
                                  <dd>{dateLong(c.startedAt, props.lang(), true)}</dd>
                                  <dt>{t(props.lang(), "kv.end")}</dt>
                                  <dd>{endedText()}</dd>
                                  <dt>{t(props.lang(), "ov.traffic")}</dt>
                                  <dd>
                                    {`↑ ${formatBytes(c.uploaded)}${sep()}↓ ${formatBytes(c.downloaded)}`}
                                  </dd>
                                </dl>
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
          <span>{pageInfo()}</span>
          <span class="tr-sp" />
          <select
            class="tr-sel"
            aria-label={t(props.lang(), "cx.perPageAria")}
            value={String(limit())}
            onChange={(e) => {
              setLimit(Number(e.currentTarget.value));
              setOffset(0);
              load();
            }}
          >
            <For each={PAGE_SIZES}>
              {(n) => (
                <option value={String(n)}>
                  {t(props.lang(), "cx.perPage", { n })}
                </option>
              )}
            </For>
          </select>
          <button
            type="button"
            class="tr-btn tr-btn-icon"
            aria-label={t(props.lang(), "cx.prev")}
            disabled={prevDisabled()}
            onClick={() => {
              setOffset(Math.max(0, offset() - limit()));
              load();
            }}
          >
            <ChevronLeft size={14} aria-hidden="true" />
          </button>
          <button
            type="button"
            class="tr-btn tr-btn-icon"
            aria-label={t(props.lang(), "cx.next")}
            disabled={nextDisabled()}
            onClick={() => {
              setOffset(offset() + limit());
              load();
            }}
          >
            <ChevronRight size={14} aria-hidden="true" />
          </button>
        </div>
      </section>
    </section>
  );
}
