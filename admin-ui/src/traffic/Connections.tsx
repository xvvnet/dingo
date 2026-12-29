import { For, Show, createEffect, createMemo, createSignal, on, onCleanup } from "solid-js";
import { ChevronLeft, ChevronRight, ListFilter, RefreshCw, Search, X } from "lucide-solid";
import type { PageProps } from "../shared";
import { ErrorState, FlowStatusBadge, RouteView, Spinner, Tag } from "./components/Badges";
import { DeviceIdCopy, DeviceIdentity, DeviceSelect, deviceDirectory } from "../devices";
import { DiagnosticItems, DomainCell, RouteNote } from "./components/FlowInfo";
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
  qs,
  shortId,
  when,
} from "./format";
import { t } from "./i18n";
import {
  NO_FILTERS,
  displayRoute,
  displayRouteLabel,
  fromLive,
  fromRecord,
  matchesFilters,
  mergeRows,
  parsePort,
  parseRouteKey,
  rangeIncludesNow,
  type ConnectionFilters,
  type Row,
} from "./connLogic";
import { parseRangeParams, plainWindow } from "./timeRange";
import {
  APP_PROTOCOLS,
  FLOW_REASONS,
  FLOW_STAGES,
  FLOW_STATUS_KEYS,
  arr,
  isNetworkKind,
  n0,
  oneOf,
  type ConnectionRecord,
  type ConnectionsResponse,
  type FlowStatus,
  type LiveDevice,
  type TimeRange,
} from "./types";
import { useLivePoll } from "./useLivePoll";

const PAGE_SIZES = [50, 100, 200] as const;
const HISTORY_REFRESH_MS = 10_000;
const HISTORY_TIMEOUT_MS = 8000;
const MAX_ACTIVE = 300;
const LOGS_AROUND_MS = 5 * 60_000;

const sameKeys = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every((k, i) => k === b[i]);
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
  const [portInput, setPortInput] = createSignal("");
  const [proxyInput, setProxyInput] = createSignal("");

  const [domain, setDomain] = createSignal("");
  const [route, setRoute] = createSignal("");
  const [rule, setRule] = createSignal("");
  const [policy, setPolicy] = createSignal("");
  const [outbound, setOutbound] = createSignal("");
  const [port, setPort] = createSignal("");
  const [proxyProtocol, setProxyProtocol] = createSignal("");
  const [routeKey, setRouteKey] = createSignal("");
  const [stage, setStage] = createSignal("");
  const [reason, setReason] = createSignal("");
  const [appProtocol, setAppProtocol] = createSignal("");

  const [email, setEmail] = createSignal("");
  const [deviceId, setDeviceId] = createSignal("");
  const [connectionId, setConnectionId] = createSignal("");
  const [status, setStatus] = createSignal("");
  const [network, setNetwork] = createSignal("");
  const [moreOpen, setMoreOpen] = createSignal(false);

  const [limit, setLimit] = createSignal(50);
  // Each page after the first starts at the cursor the one before it returned, so rows that arrive
  // meanwhile neither repeat nor push others off a page.
  const [cursors, setCursors] = createSignal<readonly string[]>([]);
  const [nextCursor, setNextCursor] = createSignal("");
  const offset = () => cursors().length * limit();
  const firstPage = () => setCursors([]);
  const [total, setTotal] = createSignal(0);
  const [rows, setRows] = createSignal<Row[]>([]);
  const [devices, setDevices] = createSignal<LiveDevice[]>([]);
  const [openRows, setOpenRows] = createSignal<ReadonlySet<string>>(new Set());

  const [loaded, setLoaded] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  const tableCols = useVisibleColumns(9);

  let seq = 0;
  let ctrl: AbortController | null = null;
  let debounceTimer: ReturnType<typeof setTimeout> | undefined;
  let wasActive = false;
  let requestedAt = 0;
  let silentRequest = false;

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
    () =>
      [status(), network(), rule(), policy(), outbound(), stage(), reason(), port(), appProtocol(), proxyProtocol()]
        .filter(Boolean).length,
  );

  const filters = createMemo<ConnectionFilters>(() => ({
    email: email(),
    deviceId: deviceId(),
    connectionId: connectionId(),
    domain: domain(),
    route: route(),
    routeKey: routeKey(),
    rule: rule(),
    policy: policy(),
    outbound: outbound(),
    network: network(),
    status: status(),
    stage: stage(),
    reason: reason(),
    port: port(),
    appProtocol: appProtocol(),
    proxyProtocol: proxyProtocol(),
  }));

  const anyFilter = createMemo(() => Object.values(filters()).some(Boolean));

  // Active connections are pinned to the first page of a range that reaches the present.
  // One exact connection is looked up at any time, so it can be live whatever the range says.
  const atHead = () => props.active() && offset() === 0 && (!!connectionId() || rangeIncludesNow(range()));
  // An exact route row from Overview counts stored samples only.
  const liveWanted = createMemo(() => atHead() && !routeKey() && (status() === "" || status() === "active"));

  const live = useLivePoll(props, liveWanted, setDevices);
  // Never show an earlier snapshot when the live view comes back.
  createEffect(() => {
    if (!liveWanted()) setDevices([]);
  });

  const merged = createMemo(() => {
    const active: Row[] = [];
    if (liveWanted() && !live.error()) {
      const f = filters();
      for (const d of devices()) {
        for (const flow of d.flows) {
          const row = fromLive(flow, d);
          if (matchesFilters(row, f)) active.push(row);
        }
      }
    }
    return mergeRows(active.slice(0, MAX_ACTIVE), rows());
  });
  // Under the Active filter, history is loaded only to recognise flows that have already ended.
  const keys = createMemo(
    () => (status() === "active" ? merged().keys.slice(0, merged().active) : merged().keys),
    [] as string[],
    { equals: sameKeys },
  );

  // A silent load is the periodic refresh: it keeps the view as it is and never preempts a user's request.
  const load = (silent = false) => {
    if (silent) {
      if (debounceTimer !== undefined) return;
      if (ctrl && (!silentRequest || Date.now() - requestedAt < HISTORY_TIMEOUT_MS)) return;
    } else if (debounceTimer !== undefined) {
      // A route change or a control click can happen before the debounce fires.
      applyTextFilters();
    }
    const my = ++seq;
    if (ctrl) ctrl.abort();
    const ac = new AbortController();
    ctrl = ac;
    requestedAt = Date.now();
    silentRequest = silent;
    // The id is exact: a time window could only hide a long-running connection.
    const w = connectionId() ? {} : plainWindow(range());
    if (!silent) {
      setBusy(true);
      setError(null);
      setNextCursor("");
    }

    const f = filters();
    // No stored sample is active, so asking for them would leave nothing to deduplicate against.
    const activeOnly = f.status === "active";
    props.api
      .get<ConnectionsResponse>(
        `/connections${qs({
          ...w,
          ...f,
          status: activeOnly ? "" : f.status,
          port: parsePort(f.port),
          limit: limit(),
          cursor: cursors().at(-1),
        })}`,
        ac.signal,
      )
      .then(
        (res) => {
          if (my !== seq) return;
          ctrl = null;
          setBusy(false);
          setError(null);
          const nextTotal = activeOnly ? 0 : n0(res?.total);
          const nextRows = arr<ConnectionRecord>(res?.connections).map(fromRecord);
          setLoaded(true);
          setTotal(nextTotal);
          setRows(nextRows);
          if (!silent) setOpenRows(new Set<string>());
          setNextCursor(activeOnly ? "" : (res?.nextCursor ?? ""));
          // Everything from this page on has expired or been removed.
          if (cursors().length && !nextRows.length) {
            firstPage();
            load();
          }
        },
        (e: unknown) => {
          if (my !== seq || isAbortError(e)) return;
          ctrl = null;
          if (silent) return;
          setBusy(false);
          setError(errMessage(e, props.lang()));
        },
      );
  };

  createEffect(() => {
    if (!atHead()) return;
    const timer = setInterval(() => {
      if (!document.hidden) load(true);
    }, HISTORY_REFRESH_MS);
    onCleanup(() => clearInterval(timer));
  });

  const applyTextFilters = () => {
    cancelDebounce();
    setConnectionId("");
    setDomain(domainInput().trim());
    setRoute(routeInput().trim());
    setRule(ruleInput().trim());
    setPolicy(policyInput().trim());
    setOutbound(outboundInput().trim());
    setPort(portInput().trim() && String(parsePort(portInput()) ?? ""));
    setProxyProtocol(proxyInput().trim());
    firstPage();
  };

  // Any condition the user changes leaves the exact-connection lookup.
  const refilter = () => {
    setConnectionId("");
    firstPage();
    load();
  };

  const flushTextRefilter = () => {
    applyTextFilters();
    refilter();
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

  // Text filters keep an input and an applied value; setting a filter from outside sets both.
  const setters: Record<keyof ConnectionFilters, (v: string) => void> = {
    email: setEmail,
    deviceId: setDeviceId,
    connectionId: setConnectionId,
    domain: (v) => (setDomain(v), setDomainInput(v)),
    route: (v) => (setRoute(v), setRouteInput(v)),
    routeKey: (v) => setRouteKey(parseRouteKey(v) ? v : ""),
    rule: (v) => (setRule(v), setRuleInput(v)),
    policy: (v) => (setPolicy(v), setPolicyInput(v)),
    outbound: (v) => (setOutbound(v), setOutboundInput(v)),
    network: (v) => setNetwork(isNetworkKind(v) ? v : ""),
    status: (v) => setStatus(oneOf(FLOW_STATUS_KEYS, v) ?? ""),
    stage: (v) => setStage(oneOf(FLOW_STAGES, v) ?? ""),
    reason: (v) => setReason(oneOf(FLOW_REASONS, v) ?? ""),
    port: (v) => {
      const p = String(parsePort(v) ?? "");
      setPort(p);
      setPortInput(p);
    },
    appProtocol: (v) => setAppProtocol(oneOf(APP_PROTOCOLS, v) ?? ""),
    proxyProtocol: (v) => (setProxyProtocol(v), setProxyInput(v)),
  };
  const filterKeys = Object.keys(NO_FILTERS) as (keyof ConnectionFilters)[];

  const clearAllFilters = () => {
    cancelDebounce();
    for (const k of filterKeys) setters[k]("");
    firstPage();
    load();
  };

  // Apply navigation params (registered before active effect so single-batch nav loads once).
  createEffect(on(props.params, (p) => {
    if (!p || Object.keys(p).length === 0) return;
    cancelDebounce();
    for (const k of filterKeys) {
      if (k in p) setters[k](p[k] || "");
    }
    if (!("deviceId" in p) && "email" in p) setDeviceId("");
    // Every navigation starts over: an exact lookup never outlives the context it came from.
    setConnectionId(p.connectionId ?? "");

    const parsedRange = parseRangeParams(p);
    if (parsedRange) setRange(parsedRange);

    const inPanel = filterKeys.filter((k) => !["email", "deviceId", "connectionId", "domain", "route", "routeKey"].includes(k));
    if (inPanel.some((k) => p[k])) {
      setMoreOpen(true);
    }
    firstPage();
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

  const toggleRow = (k: string) => {
    setOpenRows((prev) => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
  };

  // The same user's device around the end of the connection, or around now while it is still open.
  const viewLogs = (r: Row) => {
    const at = r.endedAt || Date.now();
    props.go("logs", {
      email: r.email,
      deviceId: r.deviceId,
      from: String(Math.max(0, at - LOGS_AROUND_MS)),
      to: String(at + LOGS_AROUND_MS),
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
  const nextDisabled = () => Boolean(error()) || !nextCursor();

  const select = (
    aria: "cx.stageAria" | "cx.reasonAria" | "cx.appAria",
    all: "cx.allStage" | "cx.allReason" | "cx.allApp",
    value: () => string,
    set: (v: string) => void,
    values: readonly string[],
    label: (v: string) => string,
  ) => (
    <select
      class="tr-sel"
      aria-label={t(props.lang(), aria)}
      value={value()}
      onChange={(e) => {
        set(e.currentTarget.value);
        refilter();
      }}
    >
      <option value="">{t(props.lang(), all)}</option>
      <For each={values}>{(v) => <option value={v}>{label(v)}</option>}</For>
    </select>
  );

  return (
    <section class="page tr-page" aria-labelledby="tr-h-cx">
      <header class="page-header tr-head">
        <h1 id="tr-h-cx">{t(props.lang(), "nav.connections")}</h1>
        <Tag text={t(props.lang(), "ov.sampled")} title={t(props.lang(), "ov.sampledTitle")} />
        <Show when={loaded()}>
          <span class="tr-sub muted">
            {t(props.lang(), "cx.count", { n: formatNum(total(), props.lang()) })}
            <Show when={merged().active > 0}>
              {` · ${t(props.lang(), "cx.active", { n: formatNum(merged().active, props.lang()) })}`}
            </Show>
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
              refilter();
            }}
          />
          <button
            type="button"
            class="tr-btn tr-btn-icon tr-btn-ghost"
            aria-label={t(props.lang(), "refresh")}
            title={t(props.lang(), "refresh")}
            onClick={() => {
              load();
              live.retry();
            }}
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
              setRouteKey("");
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
            refilter();
          }}
        >
          <option value="">{t(props.lang(), "all.users")}</option>
          <For each={props.users()}>
            {(u) => (
              <option value={u.email} selected={u.email === email()}>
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
            refilter();
          }}
        />

        <Show when={connectionId()}>
          <button type="button" class="tr-chip" data-chip="connection" title={connectionId()} onClick={refilter}>
            <span>{t(props.lang(), "cx.connChip", { id: shortId(connectionId()) })}</span>
            <i aria-hidden="true">
              <X size={11} />
            </i>
            <span class="tr-vh">{t(props.lang(), "cx.nearby")}</span>
          </button>
        </Show>

        <Show when={parseRouteKey(routeKey())}>
          {(key) => (
            <button
              type="button"
              class="tr-chip"
              data-chip="route"
              onClick={() => {
                setRouteKey("");
                refilter();
              }}
            >
              <span>
                {t(props.lang(), "cx.routeChip", {
                  r:
                    (key()[0] ? displayRouteLabel(key()[0]) : "—") +
                    (key()[1] ? ` · ${t(props.lang(), "ov.unconfirmed")}` : ""),
                })}
              </span>
              <i aria-hidden="true">
                <X size={11} />
              </i>
              <span class="tr-vh">{t(props.lang(), "cx.clearRoute")}</span>
            </button>
          )}
        </Show>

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
              refilter();
            }}
          >
            <option value="">{t(props.lang(), "cx.allStatus")}</option>
            <For each={FLOW_STATUS_KEYS}>
              {(k) => <option value={k}>{t(props.lang(), `fs.${k}`)}</option>}
            </For>
          </select>

          <select
            class="tr-sel"
            aria-label={t(props.lang(), "cx.networkAria")}
            value={network()}
            onChange={(e) => {
              setNetwork(e.currentTarget.value);
              refilter();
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

          {select("cx.stageAria", "cx.allStage", stage, setStage, FLOW_STAGES, (v) =>
            t(props.lang(), `st.${v as (typeof FLOW_STAGES)[number]}`))}
          {select("cx.reasonAria", "cx.allReason", reason, setReason, FLOW_REASONS, (v) =>
            t(props.lang(), `re.${v as (typeof FLOW_REASONS)[number]}`))}
          {select("cx.appAria", "cx.allApp", appProtocol, setAppProtocol, APP_PROTOCOLS, (v) => v.toUpperCase())}

          <input
            class="tr-field tr-port"
            type="text"
            inputmode="numeric"
            maxlength={5}
            placeholder={t(props.lang(), "cx.portPh")}
            aria-label={t(props.lang(), "cx.portAria")}
            aria-invalid={portInput().trim() !== "" && parsePort(portInput()) === undefined}
            value={portInput()}
            onKeyDown={onSearchKeyDown}
            onInput={(e) => {
              setPortInput(e.currentTarget.value);
              scheduleTextRefilter();
            }}
          />

          <label class="tr-search">
            <Search size={14} aria-hidden="true" />
            <input
              class="tr-field"
              type="search"
              placeholder={t(props.lang(), "cx.proxyPh")}
              aria-label={t(props.lang(), "cx.proxyAria")}
              autocomplete="off"
              spellcheck={false}
              value={proxyInput()}
              onKeyDown={onSearchKeyDown}
              onInput={(e) => {
                setProxyInput(e.currentTarget.value);
                scheduleTextRefilter();
              }}
            />
          </label>
        </div>
      </Show>

      <Show when={liveWanted() && live.error()}>
        {(msg) => (
          <div class="tr-errbar" role="alert">
            <span>{t(props.lang(), "lv.err", { m: msg() })}</span>
            <button type="button" class="tr-btn" onClick={live.retry}>
              {t(props.lang(), "retry")}
            </button>
          </div>
        )}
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
                <th scope="col" class="tr-hide-xs" title={t(props.lang(), "cx.timeTitle")}>
                  {t(props.lang(), "cx.time")}
                </th>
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
                      <ErrorState message={error()!} lang={props.lang} onRetry={() => load()} />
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
                    each={keys()}
                    fallback={
                      <tr>
                        <td colSpan={tableCols.cols()}>
                          <div class="tr-state">
                            <span>
                              {t(props.lang(), connectionId() ? "cx.noConn" : anyFilter() ? "cx.noMatch" : "cx.empty")}
                            </span>
                            <Show when={connectionId()}>
                              <button type="button" class="tr-btn" data-action="nearby" onClick={refilter}>
                                {t(props.lang(), "cx.nearby")}
                              </button>
                            </Show>
                            <Show when={anyFilter() && !connectionId()}>
                              <button type="button" class="tr-btn" onClick={clearAllFilters}>
                                {t(props.lang(), "cx.clear")}
                              </button>
                            </Show>
                          </div>
                        </td>
                      </tr>
                    }
                  >
                    {(k, i) => {
                      // Rows are keyed by identity, so a refresh updates cells without losing focus.
                      const row = createMemo<Row>((prev) => merged().byKey.get(k) ?? prev!);
                      const c = () => row();
                      const isOpen = () => openRows().has(k);
                      const detId = () => `tr-cx-d-${i()}`;
                      const shownAt = () => c().endedAt || c().startedAt;
                      const sep = () => (props.lang() === "en" ? "   " : "　");
                      const duration = () => {
                        const end = c().endedAt || (c().live ? live.updatedAt() : 0);
                        return end && c().startedAt ? dur(end - c().startedAt, props.lang()) : "";
                      };
                      const endedText = () => {
                        if (!c().endedAt) return t(props.lang(), "ongoing");
                        return props.lang() === "en"
                          ? `${dateLong(c().endedAt, props.lang(), true)} (${duration()})`
                          : `${dateLong(c().endedAt, props.lang(), true)}（${duration()}）`;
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
                            <td class="tr-hide-xs" title={dateLong(shownAt(), props.lang(), true)}>
                              {when(shownAt(), props.lang())}
                            </td>
                            <td title={c().domain}>
                              <DomainCell row={c()} lang={props.lang} />
                              <div class="tr-who tr-alt-m2">
                                <span>{c().email || "—"}</span>
                                <DeviceIdentity api={props.api} lang={props.lang} email={c().email} deviceId={c().deviceId} />
                              </div>
                            </td>
                            <td class="tr-hide-sm">
                              <RouteView route={displayRoute(c().route)} />
                              <RouteNote row={c()} lang={props.lang} class="tr-planned" />
                            </td>
                            <td class="tr-hide-sm tr-hide-m2">
                              <div class="tr-who">
                                <span title={c().email || ""}>{c().email || "—"}</span>
                                <DeviceIdentity api={props.api} lang={props.lang} email={c().email} deviceId={c().deviceId} go={props.go} />
                              </div>
                            </td>
                            <td>
                              <FlowStatusBadge status={c().status} lang={props.lang} />
                            </td>
                            <td
                              class="tr-hide-sm tr-hide-md tr-num"
                              classList={{ "tr-na": c().latency == null }}
                            >
                              {latencyText(c().latency, props.lang())}
                            </td>
                            <td class="tr-hide-sm tr-hide-md tr-num muted">
                              {duration() || "—"}
                            </td>
                            <td class="tr-num">{formatBytes(c().uploaded)}</td>
                            <td class="tr-num">{formatBytes(c().downloaded)}</td>
                          </tr>
                          <Show when={isOpen()}>
                            <tr class="tr-det" id={detId()}>
                              <td colSpan={tableCols.cols()}>
                                <dl class="tr-kv">
                                  <dt>{t(props.lang(), "cx.domain")}</dt>
                                  <dd class="tr-mono">{c().domain || "—"}</dd>
                                  <dt>{t(props.lang(), "cx.route")}</dt>
                                  <dd>
                                    {displayRoute(c().route).join(" → ") || "—"} <RouteNote row={c()} lang={props.lang} class="tr-planned" />
                                  </dd>
                                  <DiagnosticItems row={c()} lang={props.lang} />
                                  <dt>{t(props.lang(), "kv.status")}</dt>
                                  <dd>{c().status ? t(props.lang(), `fs.${c().status as FlowStatus}`) : "—"}</dd>
                                  <dt>{t(props.lang(), "kv.latency")}</dt>
                                  <dd>{latencyText(c().latency, props.lang())}</dd>
                                  <dt>{t(props.lang(), "cx.user")}</dt>
                                  <dd>{c().email || "—"}</dd>
                                  <dt>{t(props.lang(), "kv.device")}</dt>
                                  <dd>
                                    <DeviceIdentity api={props.api} lang={props.lang} email={c().email} deviceId={c().deviceId} go={props.go} />
                                    <Show when={c().deviceId}>
                                      <div><DeviceIdCopy deviceId={c().deviceId} lang={props.lang} /></div>
                                    </Show>
                                  </dd>
                                  <dt>{t(props.lang(), "kv.start")}</dt>
                                  <dd>{c().startedAt ? dateLong(c().startedAt, props.lang(), true) : "—"}</dd>
                                  <dt>{t(props.lang(), "kv.end")}</dt>
                                  <dd>{endedText()}</dd>
                                  <dt>{t(props.lang(), "ov.traffic")}</dt>
                                  <dd>
                                    {`↑ ${formatBytes(c().uploaded)}${sep()}↓ ${formatBytes(c().downloaded)}`}
                                  </dd>
                                </dl>
                                <Show when={c().email && c().deviceId}>
                                  <div class="tr-det-acts">
                                    <button type="button" class="tr-btn" data-action="logs" onClick={() => viewLogs(c())}>
                                      {t(props.lang(), "cx.logs")}
                                    </button>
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

        <Show when={liveWanted() && devices().some((d) => d.partial)}>
          <div class="tr-more">{t(props.lang(), "lv.partialNote")}</div>
        </Show>

        <div class="tr-pager">
          <span>{pageInfo()}</span>
          <span class="tr-sp" />
          <select
            class="tr-sel"
            aria-label={t(props.lang(), "cx.perPageAria")}
            value={String(limit())}
            onChange={(e) => {
              setLimit(Number(e.currentTarget.value));
              firstPage();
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
              setCursors(cursors().slice(0, -1));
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
              setCursors([...cursors(), nextCursor()]);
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
