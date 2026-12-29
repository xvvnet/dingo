import { For, Show, createEffect, createMemo, createSignal, on, onCleanup, onMount } from "solid-js";
import { X } from "lucide-solid";
import type { PageProps } from "../shared";
import { ErrorState, Spinner, Tag } from "./components/Badges";
import { DeviceSelect } from "../devices";
import { RangeControl } from "./components/RangeControl";
import { TrafficChart } from "./components/TrafficChart";
import {
  bucketName,
  bytesParts,
  errMessage,
  formatBytes,
  formatNum,
  hms,
  isAbortError,
  qs,
} from "./format";
import { t } from "./i18n";
import { NO_FILTERS, displayRouteLabel, routeKeyOf } from "./connLogic";
import {
  buildSeries,
  isLiveRange,
  parseRangeParams,
  rangeToParams,
  windowOf,
  type BucketWindow,
  type ChartSeriesData,
} from "./timeRange";
import {
  arr,
  n0,
  type StatsResponse,
  type StatsTopDomain,
  type StatsTopRoute,
  type StatsTopUser,
  type TimeRange,
} from "./types";

interface OverviewSnapshot {
  r: StatsResponse;
  w: BucketWindow;
  series: ChartSeriesData;
  peak: number;
}

interface TopItem {
  name: string;
  /** Shown instead of `name`, which stays the filter value. */
  label?: string;
  /** Route rows: the exact row to open (`routeKeyOf`). */
  routeKey?: string;
  downloaded: number;
  uploaded: number;
  count?: number;
}

const SKELETON_WIDTHS = [88, 77, 66, 55, 44] as const;

export function Overview(props: PageProps) {
  const [range, setRange] = createSignal<TimeRange>({ preset: "24h" });
  const [prevRange, setPrevRange] = createSignal<TimeRange | null>(null);
  const [email, setEmail] = createSignal("");
  const [deviceId, setDeviceId] = createSignal("");

  const [loaded, setLoaded] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [snap, setSnap] = createSignal<OverviewSnapshot | null>(null);
  const [updatedAt, setUpdatedAt] = createSignal(0);

  let seq = 0;
  let ctrl: AbortController | null = null;
  let wasActive = false;

  const abortInflight = () => {
    seq += 1;
    if (ctrl) {
      ctrl.abort();
      ctrl = null;
    }
  };

  const load = (showBusy: boolean) => {
    const my = ++seq;
    if (ctrl) ctrl.abort();
    const ac = new AbortController();
    ctrl = ac;
    const w = windowOf(range());
    if (showBusy) {
      setBusy(true);
      if (!loaded()) setError(null);
    }

    props.api
      .get<StatsResponse>(
        `/stats${qs({
          from: w.from,
          to: w.to,
          bucket: w.bucket,
          email: email(),
          deviceId: deviceId(),
        })}`,
        ac.signal,
      )
      .then(
        (r) => {
          if (my !== seq) return;
          ctrl = null;
          const series = buildSeries(r, w);
          let peak = 0;
          for (const v of series.down) {
            if (v > peak) peak = v;
          }
          setLoaded(true);
          setBusy(false);
          setError(null);
          setSnap({ r, w, series, peak });
          setUpdatedAt(Date.now());
        },
        (e: unknown) => {
          if (my !== seq || isAbortError(e)) return;
          ctrl = null;
          setBusy(false);
          setError(errMessage(e, props.lang()));
        },
      );
  };

  // Apply navigation params (registered before active effect so single-batch nav loads once).
  createEffect(on(props.params, (p) => {
    if (!p || Object.keys(p).length === 0) return;
    let changed = false;
    if ("email" in p) {
      setEmail(p.email || "");
      setDeviceId(p.deviceId || "");
      changed = true;
    } else if ("deviceId" in p) {
      setDeviceId(p.deviceId || "");
      changed = true;
    }
    const parsedRange = parseRangeParams(p);
    if (parsedRange) {
      setRange(parsedRange);
      setPrevRange(null);
      changed = true;
    }
    if (changed && wasActive) {
      load(true);
    }
  }));

  createEffect(on(props.active, (active) => {
    wasActive = active;
    if (active) load(false);
    else abortInflight();
  }));

  // Polling schedule: 10s for 1h live preset, 60s for other presets, off for custom or inactive.
  createEffect(() => {
    if (!props.active()) return;
    const r = range();
    const every = isLiveRange(r) ? 10_000 : r.preset ? 60_000 : 0;
    if (!every) return;
    const timer = setInterval(() => {
      if (!document.hidden) load(false);
    }, every);
    onCleanup(() => clearInterval(timer));
  });

  onMount(() => {
    const onVisible = () => {
      if (props.active() && !document.hidden && loaded() && range().preset) {
        load(false);
      }
    };
    document.addEventListener("visibilitychange", onVisible);
    onCleanup(() => {
      document.removeEventListener("visibilitychange", onVisible);
      abortInflight();
    });
  });

  const handleRangeChange = (next: TimeRange) => {
    setRange(next);
    setPrevRange(null);
    load(true);
  };

  const handleZoom = (from: number, to: number) => {
    if (!prevRange()) setPrevRange(range());
    setRange({ from, to });
    load(true);
  };

  const resetZoom = () => {
    const prev = prevRange();
    if (!prev) return;
    setRange(prev);
    setPrevRange(null);
    load(true);
  };

  const pickTop = (kind: "domain" | "route" | "user", { name, routeKey }: TopItem) => {
    // A route row without a route is still a set of connections; the other "—" rows are not filterable.
    if (name === "—" && !routeKey) return;
    if (kind === "user") {
      const nextEmail = email() === name ? "" : name;
      setEmail(nextEmail);
      setDeviceId("");
      load(true);
      return;
    }
    props.go("connections", {
      ...NO_FILTERS,
      domain: kind === "domain" ? name : "",
      routeKey: routeKey ?? "",
      email: email(),
      deviceId: deviceId(),
      ...rangeToParams(range()),
    });
  };

  const hasUnknownEmail = createMemo(() => {
    const cur = email();
    return Boolean(cur && !props.users().some((u) => u.email === cur));
  });

  const downParts = createMemo(() => {
    const s = snap();
    return s ? bytesParts(n0(s.r.downloaded)) : null;
  });
  const upParts = createMemo(() => {
    const s = snap();
    return s ? bytesParts(n0(s.r.uploaded)) : null;
  });
  const peakParts = createMemo(() => {
    const s = snap();
    if (!s) return null;
    const [val, unit] = bytesParts(s.peak);
    return [val, `${unit}/s`] as const;
  });

  const topDomains = createMemo<TopItem[]>(() =>
    arr<StatsTopDomain>(snap()?.r.topDomains).map((x) => ({
      name: x.domain == null || x.domain === "" ? "—" : String(x.domain),
      downloaded: n0(x.downloaded),
      uploaded: n0(x.uploaded),
      count: x.count,
    })),
  );
  const topRoutes = createMemo<TopItem[]>(() =>
    arr<StatsTopRoute>(snap()?.r.topRoutes).map((x) => ({
      name: x.route == null || x.route === "" ? "—" : String(x.route),
      label:
        displayRouteLabel(x.route == null || x.route === "" ? "—" : String(x.route)) +
        (x.unconfirmed ? ` · ${t(props.lang(), "ov.unconfirmed")}` : ""),
      routeKey: routeKeyOf(String(x.route ?? ""), x.unconfirmed === true),
      downloaded: n0(x.downloaded),
      uploaded: n0(x.uploaded),
      count: x.count,
    })),
  );
  const topUsers = createMemo<TopItem[]>(() =>
    arr<StatsTopUser>(snap()?.r.topUsers).map((x) => ({
      name: x.email == null || x.email === "" ? "—" : String(x.email),
      downloaded: n0(x.downloaded),
      uploaded: n0(x.uploaded),
    })),
  );

  const renderTopPanel = (
    titleKey: "ov.domains" | "ov.routes" | "ov.users",
    items: () => TopItem[],
    kind: "domain" | "route" | "user",
    sampled: boolean,
  ) => {
    const maxTotal = createMemo(() => {
      let max = 0;
      for (const x of items()) {
        max = Math.max(max, x.downloaded + x.uploaded);
      }
      return max;
    });

    return (
      <section class="panel tr-top" aria-label={t(props.lang(), titleKey)}>
        <h2>
          <span>{t(props.lang(), titleKey)}</span>
          <Show when={sampled}>
            <Tag text={t(props.lang(), "ov.sampled")} title={t(props.lang(), "ov.sampledTitle")} />
          </Show>
        </h2>
        <ol>
          <Show
            when={loaded()}
            fallback={
              <Show
                when={!error()}
                fallback={<li class="tr-top-empty">—</li>}
              >
                <For each={SKELETON_WIDTHS}>
                  {(w) => (
                    <li class="tr-skr">
                      <span class="tr-sk" style={{ width: `${w}%` }} />
                    </li>
                  )}
                </For>
              </Show>
            }
          >
            <For each={items()} fallback={<li class="tr-top-empty">{t(props.lang(), "ov.none")}</li>}>
              {(item) => {
                const shown = item.label ?? item.name;
                const pressed = () => kind === "user" && email() === item.name;
                const actionLabel = () =>
                  kind === "user"
                    ? t(props.lang(), pressed() ? "ov.unfilter" : "ov.filterUser", { n: shown })
                    : t(props.lang(), "ov.viewConn", { n: shown });
                const total = item.downloaded + item.uploaded;
                const downPct = () => (maxTotal() ? (item.downloaded / maxTotal()) * 100 : 0);
                const upPct = () => (maxTotal() ? (item.uploaded / maxTotal()) * 100 : 0);
                return (
                  <li>
                    <button
                      type="button"
                      class="tr-trow"
                      title={shown}
                      aria-label={t(props.lang(), "ov.rowAria", {
                        l: actionLabel(),
                        d: formatBytes(item.downloaded),
                        u: formatBytes(item.uploaded),
                      })}
                      aria-pressed={kind === "user" ? pressed() : undefined}
                      onClick={() => pickTop(kind, item)}
                    >
                      <span class="tr-trow-n" classList={{ "tr-mono": kind === "domain" }}>
                        {shown}
                      </span>
                      <span class="tr-trow-v">
                        <Show when={item.count != null}>
                          <span class="tr-trow-c">
                            {t(props.lang(), "ov.times", { n: formatNum(item.count, props.lang()) })}
                          </span>
                        </Show>
                        {formatBytes(total)}
                      </span>
                      <span class="tr-bar" aria-hidden="true">
                        <i class="tr-bar-d" style={{ width: `${downPct()}%` }} />
                        <i class="tr-bar-u" style={{ width: `${upPct()}%` }} />
                      </span>
                    </button>
                  </li>
                );
              }}
            </For>
          </Show>
        </ol>
      </section>
    );
  };

  return (
    <section class="page tr-page" aria-labelledby="tr-h-ov">
      <header class="page-header tr-head">
        <h1 id="tr-h-ov">{t(props.lang(), "nav.overview")}</h1>
        <Show when={isLiveRange(range())}>
          <span class="tr-live">
            <i aria-hidden="true" />
            <span>{t(props.lang(), "ov.live")}</span>
          </span>
        </Show>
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
        <div class="tr-ctl">
          <select
            class="tr-sel"
            aria-label={t(props.lang(), "f.user")}
            value={email()}
            onChange={(e) => {
              setEmail(e.currentTarget.value);
              setDeviceId("");
              load(true);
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
              load(true);
            }}
          />

          <RangeControl
            range={range}
            lang={props.lang}
            active={props.active}
            onChange={handleRangeChange}
          />
        </div>
      </header>

      <Show when={error()}>
        {(msg) => (
          <div class="panel tr-err-panel">
            <ErrorState message={msg()} lang={props.lang} onRetry={() => load(true)} />
          </div>
        )}
      </Show>

      <section class="panel tr-ov-main" aria-label={t(props.lang(), "ov.traffic")}>
        <div class="tr-stats">
          <div class="tr-stat">
            <span class="tr-stat-k">
              <i class="tr-dot-down" aria-hidden="true" />
              <span>{t(props.lang(), "ov.down")}</span>
            </span>
            <b>
              <Show
                when={downParts()}
                fallback={
                  error() ? "—" : <span class="tr-sk tr-sk-stat" />
                }
              >
                {(p) => (
                  <>
                    {p()[0]}
                    <small>{p()[1]}</small>
                  </>
                )}
              </Show>
            </b>
          </div>

          <div class="tr-stat">
            <span class="tr-stat-k">
              <i class="tr-dot-up" aria-hidden="true" />
              <span>{t(props.lang(), "ov.up")}</span>
            </span>
            <b>
              <Show
                when={upParts()}
                fallback={
                  error() ? "—" : <span class="tr-sk tr-sk-stat" />
                }
              >
                {(p) => (
                  <>
                    {p()[0]}
                    <small>{p()[1]}</small>
                  </>
                )}
              </Show>
            </b>
          </div>

          <div
            class="tr-stat"
            title={
              snap()
                ? t(props.lang(), "ov.peakTitle", { b: bucketName(snap()!.w.bucket, props.lang()) })
                : t(props.lang(), "ov.peakTitle0")
            }
          >
            <span class="tr-stat-k">
              <span>{t(props.lang(), "ov.peak")}</span>
              <Show when={snap()}>
                {(s) => (
                  <span class="tr-faint">
                    {t(props.lang(), "ov.peakSfx", { b: bucketName(s().w.bucket, props.lang()) })}
                  </span>
                )}
              </Show>
            </span>
            <b>
              <Show
                when={peakParts()}
                fallback={
                  error() ? "—" : <span class="tr-sk tr-sk-stat" />
                }
              >
                {(p) => (
                  <>
                    {p()[0]}
                    <small>{p()[1]}</small>
                  </>
                )}
              </Show>
            </b>
          </div>

          <div class="tr-stat" title={t(props.lang(), "ov.activeTitle")}>
            <span class="tr-stat-k">
              <span>{t(props.lang(), "ov.active")}</span>
            </span>
            <b>
              <Show
                when={snap()}
                fallback={
                  error() ? "—" : <span class="tr-sk tr-sk-stat" />
                }
              >
                {(s) => formatNum(s().r.activeDevices, props.lang())}
              </Show>
            </b>
          </div>

          <span class="tr-sp" />

          <Show when={prevRange()}>
            <button type="button" class="tr-chip" onClick={resetZoom}>
              <span>{t(props.lang(), "ov.zoomed")}</span>
              <i aria-hidden="true">
                <X size={11} />
              </i>
              <span class="tr-vh">{t(props.lang(), "ov.zoomReset")}</span>
            </button>
          </Show>
        </div>

        <TrafficChart
          data={() => snap()?.series ?? null}
          loading={() => busy() && loaded()}
          lang={props.lang}
          active={props.active}
          onZoom={handleZoom}
          onReset={resetZoom}
        />
      </section>

      <div class="tr-tops">
        {renderTopPanel("ov.domains", topDomains, "domain", true)}
        {renderTopPanel("ov.routes", topRoutes, "route", true)}
        {renderTopPanel("ov.users", topUsers, "user", false)}
      </div>
    </section>
  );
}
