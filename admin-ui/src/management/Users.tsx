import { For, Match, Show, Switch, createEffect, createMemo, createSignal, createUniqueId, on, onCleanup, type JSX } from "solid-js";
import { ChevronDown, History, KeyRound, LogOut, Plus, Radio, ScrollText, Search, TrendingUp, UserCheck, UserX } from "lucide-solid";
import type { PageProps } from "../shared";
import type { User } from "../api/types";
import { APPLY_STATUS, errorText, initial, isAbort, qs, readDevices, readLive, readUsage, type DeviceRow, type LiveDevice, type Usage } from "./data";
import { bytesParts } from "./i18n";
import { ConfirmModal, Spinner } from "./Modal";
import { CreateUserModal, ResetPasswordModal } from "./UserDialogs";
import { useI18n } from "./useI18n";
import { searchUsers } from "./search";
import { DeviceIdCopy, deviceDirectory, deviceKey } from "../devices";
import { DeviceDiagnostics } from "../diagnostics/DeviceDiagnostics";
import "./management.css";
import { failureText } from "../failure";
import { NO_FILTERS } from "../traffic/connLogic";

type DialogState =
  | null
  | { kind: "create" }
  | { kind: "reset"; email: string }
  | { kind: "disable"; email: string }
  | { kind: "revoke"; email: string; deviceId: string };

type Loadable<T> =
  | { email: string; phase: "loading" }
  | { email: string; phase: "error"; message: string }
  | ({ email: string; phase: "ready" } & T);

type DevicesState = Loadable<{ devices: DeviceRow[]; live: Map<string, LiveDevice> }>;
type UsageState = Loadable<{ usage: Usage }>;

const DAY = 86_400_000;
const NARROW = "(max-width: 960px)";
const MEDIUM = "(max-width: 1360px)";
const VPN_STATES = ["connected", "connecting", "disconnecting", "disconnected", "error"] as const;

/** Whether a media query matches, kept current for as long as the calling component lives. */
function createMedia(media: string) {
  const query = typeof matchMedia === "function" ? matchMedia(media) : null;
  const [matches, setMatches] = createSignal(!!query?.matches);
  if (query) {
    const update = () => setMatches(query.matches);
    query.addEventListener("change", update);
    onCleanup(() => query.removeEventListener("change", update));
  }
  return matches;
}

export function Users(props: PageProps) {
  const i18n = useI18n(props.lang);
  const { t, num, day, dateLong, ago } = i18n;

  const [query, setQuery] = createSignal("");
  const [selected, setSelected] = createSignal("");
  const [dialog, setDialog] = createSignal<DialogState>(null);
  const [tick, setTick] = createSignal(0);
  const [devices, setDevices] = createSignal<DevicesState | null>(null);
  const [usage, setUsage] = createSignal<UsageState | null>(null);
  const [revoking, setRevoking] = createSignal<ReadonlySet<string>>(new Set());
  const [busyUser, setBusyUser] = createSignal("");
  const [expanded, setExpanded] = createSignal<ReadonlySet<string>>(new Set());
  /** A device another page asked for, until its row is on screen. */
  const [wanted, setWanted] = createSignal<{ email: string; deviceId: string } | null>(null);
  const directory = deviceDirectory(props.api);
  const deviceText = (email: string, deviceId: string) => directory.label(email, deviceId, props.lang()).text;
  const narrow = createMedia(NARROW);
  const medium = createMedia(MEDIUM);
  const headingId = createUniqueId();
  const ids = createUniqueId();
  let detailEl: HTMLElement | undefined;

  /** False once the page is unmounted (sign-out): late replies must not notify or touch state. */
  let alive = true;
  onCleanup(() => { alive = false; });

  const fail = (e: unknown) => {
    if (alive && !isAbort(e)) props.notify(errorText(e, t("err.unknown")), "error");
  };

  /* ── list ── */
  const sorted = createMemo(() => [...props.users()].sort((a, b) => a.email.localeCompare(b.email)));
  const filtered = createMemo(() => searchUsers(sorted(), query(), directory.list, props.lang()));
  const current = createMemo(() => props.users().find((u) => u.email === selected()) ?? null);
  const currentEmail = createMemo(() => current()?.email ?? "");

  const select = (email: string) => {
    setWanted(null);
    setSelected(email);
    if (narrow()) {
      const reduce = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
      queueMicrotask(() => detailEl?.scrollIntoView?.({ block: "start", behavior: reduce ? "auto" : "smooth" }));
    }
  };

  // Navigation can hand over `email` and `deviceId`: show that user, and that device's details.
  // Each hand-over applies once, so coming back later keeps whatever was chosen since.
  let handled: Record<string, string> | undefined;
  createEffect(on([() => props.active(), () => props.params(), () => props.users()], ([active, params, users]) => {
    const email = params.email;
    if (!active || params === handled || !email || !users.some((u) => u.email === email)) return;
    handled = params;
    setSelected(email);
    setWanted(params.deviceId ? { email, deviceId: params.deviceId } : null);
    if (params.deviceId) setQuery("");
  }));

  createEffect(() => {
    const target = wanted();
    const state = devices();
    if (!target || !props.active() || state?.phase !== "ready" || state.email !== target.email) return;
    if (!state.devices.some((d) => d.deviceId === target.deviceId)) return;
    const key = deviceKey(target.email, target.deviceId);
    setWanted(null);
    setExpanded((s) => new Set(s).add(key));
    queueMicrotask(() => {
      const toggle = document.getElementById(toggleId(key));
      toggle?.scrollIntoView?.({ block: "center" });
      toggle?.focus({ preventScroll: true });
    });
  });

  // Other administrators can change the list while this page is hidden.
  createEffect(on(props.active, (active) => {
    if (active) {
      void props.refreshUsers();
      // Every user's devices, so the search can find a user by one of them.
      void directory.refresh();
    } else setDialog(null);
  }));

  /* ── detail data: refetched when the selection changes, on every return to this route and after changes ── */
  createEffect(on([currentEmail, () => props.active(), tick], ([email, active]) => {
    if (!email || !active) return;
    const ctl = new AbortController();
    onCleanup(() => ctl.abort());
    void loadDevices(email, ctl.signal);
    void loadUsage(email, ctl.signal);
  }));

  async function loadDevices(email: string, signal: AbortSignal) {
    setDevices((prev) => (prev?.email === email && prev.phase === "ready" ? prev : { email, phase: "loading" }));
    try {
      const [res, live] = await Promise.all([
        props.api.get<unknown>(`/devices${qs({ email })}`, signal),
        // Online and deployment status only; its failure never blocks the device list.
        props.api.get<unknown>("/live", signal).then(readLive, (e: unknown) => { if (isAbort(e)) throw e; return [] as LiveDevice[]; }),
      ]);
      if (signal.aborted) return;
      directory.put(email, res);
      const mine = live.filter((d) => !d.email || d.email === email.toLowerCase());
      setDevices({ email, phase: "ready", devices: readDevices(res), live: new Map(mine.map((d) => [d.deviceId, d])) });
    } catch (e) {
      if (signal.aborted || isAbort(e)) return;
      if (devices()?.email === email && devices()?.phase === "ready") fail(e);
      else setDevices({ email, phase: "error", message: errorText(e, t("err.unknown")) });
    }
  }

  async function loadUsage(email: string, signal: AbortSignal) {
    setUsage((prev) => (prev?.email === email && prev.phase === "ready" ? prev : { email, phase: "loading" }));
    const to = Date.now();
    try {
      const res = await props.api.get<unknown>(`/stats${qs({ from: to - 30 * DAY, to: to + 1, bucket: DAY, email })}`, signal);
      if (signal.aborted) return;
      setUsage({ email, phase: "ready", usage: readUsage(res) });
    } catch (e) {
      if (signal.aborted || isAbort(e)) return;
      setUsage({ email, phase: "error", message: errorText(e, t("err.unknown")) });
    }
  }

  const reload = () => setTick((n) => n + 1);

  /* ── actions ── */
  async function setDisabled(email: string, disabled: boolean) {
    setBusyUser(email);
    try {
      await props.api.request("POST", "/users/update", { email, disabled });
      if (!alive) return;
      props.notify(t(disabled ? "us.disableDone" : "us.enableDone", { e: email }), "success");
      await props.refreshUsers();
      reload();
    } catch (e) {
      fail(e);
    } finally {
      setBusyUser((b) => (b === email ? "" : b));
    }
  }

  async function revoke(email: string, deviceId: string) {
    const key = deviceKey(email, deviceId);
    const name = deviceText(email, deviceId);
    setRevoking((s) => new Set(s).add(key));
    try {
      await props.api.request("POST", "/devices/revoke", { email, deviceId });
      if (!alive) return;
      props.notify(t("us.revokeDone", { d: name }), "success");
      reload();
    } catch (e) {
      fail(e);
    } finally {
      setRevoking((s) => { const next = new Set(s); next.delete(key); return next; });
    }
  }

  async function createUser(email: string, password: string) {
    await props.api.request("POST", "/users", { email, password });
    setDialog(null);
    if (!alive) return;
    props.notify(t("us.createDone", { e: email }), "success");
    await props.refreshUsers();
    // The server may normalise the address; select the user it actually stored.
    const stored = props.users().find((u) => u.email.toLowerCase() === email.toLowerCase());
    select(stored?.email ?? email);
  }

  async function resetPassword(email: string, password: string) {
    await props.api.request("POST", "/users/update", { email, password });
    setDialog(null);
    if (!alive) return;
    props.notify(t("us.resetDone"), "success");
    await props.refreshUsers();
    reload();
  }

  const exists = (email: string) => props.users().some((u) => u.email.toLowerCase() === email.toLowerCase());
  const passwordCopied = () => { if (alive) props.notify(t("pw.copied"), "success"); };
  const toggleExpanded = (key: string) =>
    setExpanded((s) => { const next = new Set(s); if (!next.delete(key)) next.add(key); return next; });
  const domId = (key: string) => `${ids}-${encodeURIComponent(key).replace(/%/g, "_")}`;
  const toggleId = (key: string) => `${domId(key)}-toggle`;

  /* ── pieces ── */
  const Badge = (p: { tone?: "ok" | "bad" | "info" | ""; children: JSX.Element }) => (
    <span class="mg-badge" classList={{ ok: p.tone === "ok", bad: p.tone === "bad", info: p.tone === "info" }}>
      <i aria-hidden="true" />{p.children}
    </span>
  );

  const Stat = (p: { label: string; title?: string; state: () => UsageState | null; pick: (u: Usage) => JSX.Element }) => (
    <div class="mg-stat" title={p.title}>
      <span class="mg-stat-k">{p.label}</span>
      <b class="mg-stat-v">
        <Switch fallback={<span class="mg-skel" />}>
          <Match when={(() => { const s = p.state(); return s?.phase === "ready" ? s : null; })()}>
            {(s) => p.pick(s().usage)}
          </Match>
          <Match when={p.state()?.phase === "error"}>—</Match>
        </Switch>
      </b>
    </div>
  );
  const Bytes = (p: { value: number }) => {
    const parts = () => bytesParts(p.value);
    return <>{parts()[0]}<small>{parts()[1]}</small></>;
  };

  const StatusCell = (p: { d: DeviceRow; live: LiveDevice | undefined }) => (
    <Show
      when={!p.d.revoked}
      fallback={<span class="mg-badge"><i aria-hidden="true" />{t("us.revoked")}</span>}
    >
      <Show when={p.live} fallback={<Badge tone="ok">{t("us.valid")}</Badge>}>
        {(live) => (
          <div class="mg-two">
            <Badge tone={live().online ? "ok" : ""}>{t(live().online ? "us.online" : "us.offline")}</Badge>
            <span class="mg-sm">
              {t(live().target && live().target !== live().revision ? "us.revTo" : "us.revLine", { r: num(live().revision), t: num(live().target) })}
              <Show when={live().apply && (live().online || live().apply !== "offline")}>
                {" · "}{t(`ap.${live().apply as (typeof APPLY_STATUS)[number]}`)}
                <Show when={live().apply === "failed" && live().failure}>
                  {" · "}{failureText(live().failure, props.lang())}
                </Show>
              </Show>
            </span>
          </div>
        )}
      </Show>
    </Show>
  );

  const DeviceDetail = (p: { email: string; d: DeviceRow; live: LiveDevice | undefined }) => {
    const rows = createMemo((): Array<[string, JSX.Element]> => {
      const info = p.d.info;
      const live = p.live;
      const vpn = live?.online && (VPN_STATES as readonly string[]).includes(live.state)
        ? t(`vpn.${live.state as (typeof VPN_STATES)[number]}`)
        : "";
      const known: Array<[Parameters<typeof t>[0], string | undefined]> = [
        ["us.dName", info?.name], ["us.dModel", info?.model], ["us.dModelId", info?.modelId], ["us.dOs", info?.os],
        ["us.dOsVer", info?.osVersion], ["us.dArch", info?.arch], ["us.dApp", info?.appVersion],
      ];
      const out: Array<[string, JSX.Element]> = [
        [t("us.status"), <StatusCell d={p.d} live={live} />],
        [t("us.lastSeen"), p.d.lastSeenAt ? `${dateLong(p.d.lastSeenAt, true)} (${ago(p.d.lastSeenAt)})` : ago(p.d.lastSeenAt)],
        [t("us.signedIn"), p.d.createdAt ? dateLong(p.d.createdAt) : "—"],
      ];
      if (vpn) out.push([t("us.dVpn"), vpn]);
      out.push(...known.filter((r) => r[1]).map((r): [string, JSX.Element] => [t(r[0]), r[1]!]));
      out.push(...(info?.extra ?? []).map((r): [string, JSX.Element] => [r[0], r[1]]));
      out.push([t("us.devId"), <DeviceIdCopy deviceId={p.d.deviceId} lang={props.lang} />]);
      return out;
    });
    const params = () => ({ email: p.email, deviceId: p.d.deviceId });
    return (
      <>
        <dl class="mg-kv">
          <For each={rows()}>{(r) => <><dt>{r[0]}</dt><dd>{r[1]}</dd></>}</For>
        </dl>
        <div class="mg-dev-acts">
          <button type="button" class="mg-btn" onClick={() => props.go("live", params())}>
            <Radio size={13} aria-hidden="true" />{t("nav.live")}
          </button>
          <button
            type="button"
            class="mg-btn"
            onClick={() => props.go("connections", { ...NO_FILTERS, ...params() })}
          >
            <History size={13} aria-hidden="true" />{t("us.dHistory")}
          </button>
          <button type="button" class="mg-btn" onClick={() => props.go("logs", { ...params(), level: "", module: "" })}>
            <ScrollText size={13} aria-hidden="true" />{t("nav.logs")}
          </button>
        </div>
        <div class="mg-diag">
          <DeviceDiagnostics
            api={props.api}
            lang={props.lang()}
            active={props.active()}
            email={p.email}
            deviceId={p.d.deviceId}
            deviceName={directory.label(p.email, p.d.deviceId, props.lang()).name}
            revoked={p.d.revoked}
          />
        </div>
      </>
    );
  };

  const DeviceTable = (p: { email: string; rows: DeviceRow[]; live: Map<string, LiveDevice> }) => (
    <div class="table-wrap mg-devwrap">
      <table class="mg-table">
        <caption class="mg-vh">{t("us.devList")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("us.device")}</th>
            <th scope="col" class="mg-hide-md">{t("us.signedIn")}</th>
            <th scope="col" class="mg-hide-sm">{t("us.lastSeen")}</th>
            <th scope="col">{t("us.status")}</th>
            <th scope="col"><span class="mg-vh">{t("us.actions")}</span></th>
          </tr>
        </thead>
        <tbody>
          <For each={p.rows}>
            {(d) => {
              const key = deviceKey(p.email, d.deviceId);
              const label = () => directory.label(p.email, d.deviceId, props.lang());
              const detailId = domId(key);
              const open = () => expanded().has(key);
              return (
                <>
                  <tr>
                    <td>
                      <div class="mg-dev">
                        <span class="mg-dev-name">{label().name}</span>
                        <Show when={label().detail}><span class="mg-dev-sys">{label().detail}</span></Show>
                        <span class="mg-only-sm mg-dev-sys">{t("us.lastSeen")} · {ago(d.lastSeenAt)}</span>
                        <button
                          type="button"
                          id={toggleId(key)}
                          class="mg-link"
                          aria-expanded={open()}
                          aria-controls={detailId}
                          aria-label={t("us.dMore", { d: label().text })}
                          onClick={() => toggleExpanded(key)}
                        >
                          {t(open() ? "us.dHide" : "us.dDetails")}
                          <span class="mg-chev" classList={{ up: open() }}><ChevronDown size={12} aria-hidden="true" /></span>
                        </button>
                      </div>
                    </td>
                    <td class="mg-hide-md" title={dateLong(d.createdAt)}>{day(d.createdAt)}</td>
                    <td class="mg-hide-sm" title={d.lastSeenAt ? dateLong(d.lastSeenAt, true) : ""}>{ago(d.lastSeenAt)}</td>
                    <td><StatusCell d={d} live={p.live.get(d.deviceId)} /></td>
                    <td class="mg-act">
                      <Show when={!d.revoked}>
                        <button
                          type="button"
                          class="mg-btn danger"
                          disabled={revoking().has(key)}
                          aria-label={t("us.revokeAria", { d: label().text })}
                          onClick={() => setDialog({ kind: "revoke", email: p.email, deviceId: d.deviceId })}
                        >
                          <LogOut size={13} aria-hidden="true" />{t("us.revoke")}
                        </button>
                      </Show>
                    </td>
                  </tr>
                  <tr class="mg-detail-row" id={detailId} hidden={!open()}>
                    <td colspan={narrow() ? 3 : medium() ? 4 : 5}>
                      <Show when={open()}><DeviceDetail email={p.email} d={d} live={p.live.get(d.deviceId)} /></Show>
                    </td>
                  </tr>
                </>
              );
            }}
          </For>
        </tbody>
      </table>
    </div>
  );

  const DevicesSection = (p: { email: string }) => {
    const state = createMemo(() => { const s = devices(); return s?.email === p.email ? s : null; });
    const ready = () => { const s = state(); return s?.phase === "ready" ? s : null; };
    const summary = () => {
      const r = ready();
      if (!r || !r.devices.length) return "";
      const active = r.devices.filter((d) => !d.revoked).length;
      return t("us.devActive", { n: num(active) }) + (r.devices.length > active ? t("us.devRevoked", { n: num(r.devices.length - active) }) : "");
    };
    return (
      <>
        <div class="mg-sec-h"><h3>{t("us.devices")}</h3><span class="muted">{summary()}</span></div>
        <Switch fallback={<div class="mg-state"><Spinner /><span class="mg-vh">{t("loading")}</span></div>}>
          <Match when={ready()}>
            {(r) => (
              <Show when={r().devices.length} fallback={<div class="mg-state muted">{t("us.noDev")}</div>}>
                <DeviceTable email={p.email} rows={r().devices} live={r().live} />
              </Show>
            )}
          </Match>
          <Match when={(() => { const s = state(); return s?.phase === "error" ? s : null; })()}>
            {(e) => <ErrorState message={e().message} retry={reload} />}
          </Match>
        </Switch>
      </>
    );
  };

  const ErrorState = (p: { message: string; retry: () => void }) => (
    <div class="mg-state error" role="alert">
      <span>{p.message}</span>
      <button type="button" class="mg-btn" onClick={p.retry}>{t("retry")}</button>
    </div>
  );

  const Detail = (p: { user: () => User }) => (
    <>
      <div class="mg-uhead">
        <span class="mg-av lg" classList={{ off: p.user().disabled }} aria-hidden="true">{initial(p.user().email)}</span>
        <div class="mg-uhead-tx">
          <h2 title={p.user().email}>{p.user().email}</h2>
          <div class="mg-meta">
            <Show when={p.user().disabled} fallback={<Badge tone="ok">{t("us.active")}</Badge>}><Badge tone="bad">{t("us.disabled")}</Badge></Show>
            <span>{t("us.created", { d: day(p.user().createdAt) })}</span>
            <span>{t("us.rev", { n: num(p.user().revision) })}</span>
          </div>
        </div>
        <div class="mg-acts">
          <button type="button" class="mg-btn" onClick={() => props.go("overview", { email: p.user().email })}>
            <TrendingUp size={13} aria-hidden="true" />{t("ov.traffic")}
          </button>
          <button type="button" class="mg-btn" onClick={() => props.go("live", { email: p.user().email })}>
            <Radio size={13} aria-hidden="true" />{t("nav.live")}
          </button>
          <button type="button" class="mg-btn" onClick={() => setDialog({ kind: "reset", email: p.user().email })}>
            <KeyRound size={13} aria-hidden="true" />{t("us.reset")}
          </button>
          <button
            type="button"
            class="mg-btn"
            classList={{ danger: !p.user().disabled }}
            disabled={busyUser() === p.user().email}
            onClick={() => (p.user().disabled ? void setDisabled(p.user().email, false) : setDialog({ kind: "disable", email: p.user().email }))}
          >
            <Show when={busyUser() === p.user().email} fallback={p.user().disabled ? <UserCheck size={13} aria-hidden="true" /> : <UserX size={13} aria-hidden="true" />}><Spinner /></Show>
            {t(p.user().disabled ? "us.enable" : "us.disable")}
          </button>
        </div>
      </div>

      <section class="mg-usage" aria-label={t("us.usage")}>
        <Stat label={t("us.dl30")} state={() => { const s = usage(); return s?.email === p.user().email ? s : null; }} pick={(u) => <Bytes value={u.downloaded} />} />
        <Stat label={t("us.ul30")} state={() => { const s = usage(); return s?.email === p.user().email ? s : null; }} pick={(u) => <Bytes value={u.uploaded} />} />
        <Stat label={t("ov.active")} title={t("ov.activeTitle")} state={() => { const s = usage(); return s?.email === p.user().email ? s : null; }} pick={(u) => num(u.activeDevices)} />
      </section>

      <DevicesSection email={p.user().email} />
    </>
  );

  const disableEmail = createMemo(() => { const d = dialog(); return d?.kind === "disable" ? d.email : null; });
  const resetEmail = createMemo(() => { const d = dialog(); return d?.kind === "reset" ? d.email : null; });
  const revokeTarget = createMemo(() => { const d = dialog(); return d?.kind === "revoke" ? d : null; });

  return (
    <section class="page mg mg-users" hidden={!props.active()} aria-labelledby={headingId}>
      <header class="page-header">
        <h1 id={headingId}>{t("nav.users")}</h1>
        <span class="muted mg-count">{t("us.count", { n: num(props.users().length) })}</span>
        <span class="mg-grow" />
        <button type="button" class="mg-btn primary" onClick={() => setDialog({ kind: "create" })}>
          <Plus size={14} aria-hidden="true" />{t("us.new")}
        </button>
      </header>

      <div class="mg-split">
        <section class="panel mg-list" aria-label={t("nav.users")}>
          <label class="mg-search">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              value={query()}
              placeholder={t("us.search")}
              aria-label={t("us.searchAria")}
              autocomplete="off"
              spellcheck={false}
              onInput={(e) => setQuery(e.currentTarget.value)}
            />
          </label>
          <ul aria-label={t("us.list")}>
            <For each={filtered()} fallback={<li class="mg-state muted">{t(props.users().length ? "us.noMatch" : "us.none")}</li>}>
              {(u) => (
                <li>
                  <button type="button" class="mg-uitem" aria-current={u.email === selected() ? "true" : undefined} onClick={() => select(u.email)}>
                    <span class="mg-av" classList={{ off: u.disabled }} aria-hidden="true">{initial(u.email)}</span>
                    <span class="mg-uitem-tx">
                      <b>{u.email}</b>
                      <span classList={{ bad: u.disabled }}>{u.disabled ? t("us.disabled") : t("us.created", { d: day(u.createdAt) })}</span>
                    </span>
                  </button>
                </li>
              )}
            </For>
          </ul>
        </section>

        <section class="panel mg-detail" ref={detailEl} aria-live="polite" aria-label={t("us.detail")}>
          <Show when={current()} fallback={<div class="mg-state muted">{t(props.users().length ? "us.pick" : "us.none")}</div>}>
            {(user) => <Detail user={user} />}
          </Show>
        </section>
      </div>

      <Show when={dialog()?.kind === "create"}>
        <CreateUserModal t={t} exists={exists} onPasswordCopied={passwordCopied} onClose={() => setDialog(null)} create={createUser} />
      </Show>
      <Show when={resetEmail()}>
        {(email) => {
          const target = email();
          return <ResetPasswordModal t={t} email={target} onPasswordCopied={passwordCopied} onClose={() => setDialog(null)} reset={(pw) => resetPassword(target, pw)} />;
        }}
      </Show>
      <Show when={disableEmail()}>
        {(email) => {
          const target = email();
          return (
            <ConfirmModal
              t={t}
              danger
              title={t("us.disableTitle", { e: target })}
              message={t("us.disableMsg")}
              okLabel={t("us.disable")}
              onClose={() => setDialog(null)}
              onConfirm={() => { setDialog(null); void setDisabled(target, true); }}
            />
          );
        }}
      </Show>
      <Show when={revokeTarget()}>
        {(request) => {
          const { email, deviceId } = request();
          return (
            <ConfirmModal
              t={t}
              danger
              title={t("us.revokeTitle", { d: deviceText(email, deviceId) })}
              message={t("us.revokeMsg")}
              okLabel={t("us.revoke")}
              onClose={() => setDialog(null)}
              onConfirm={() => { setDialog(null); void revoke(email, deviceId); }}
            />
          );
        }}
      </Show>
    </section>
  );
}
