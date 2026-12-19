import { For, Show, createEffect, createMemo, createResource, createSignal, onMount } from "solid-js";
import { render } from "solid-js/web";
import { AdminApi, TOKEN_KEY, ApiError } from "./api/client";
import type { Connection, Device, Stats, User } from "./api/types";
import { createTranslator, detectLanguage, type Language } from "./i18n";
import "./styles.css";

const language = createSignal<Language>(detectLanguage());
const t = createTranslator(language[0]);
const formatBytes = (value: number) => {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let amount = Math.max(0, value);
  let index = 0;
  while (amount >= 1024 && index < units.length - 1) { amount /= 1024; index += 1; }
  return `${amount.toFixed(index ? 1 : 0)} ${units[index]}`;
};
const formatDate = (value: number | null) => value ? new Date(value).toLocaleString() : "—";

function Login(props: { onLogin: (token: string) => Promise<void>; error: string }) {
  const [token, setToken] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    if (!token().trim()) return;
    setBusy(true);
    try { await props.onLogin(token().trim()); } finally { setBusy(false); }
  };
  return <main class="login"><form onSubmit={submit}>
    <div class="brand-mark">D</div><h1>{t("title")}</h1>
    <input type="password" value={token()} onInput={(event) => setToken(event.currentTarget.value)} placeholder={t("login")} autocomplete="current-password" required />
    <button class="primary" disabled={busy()}>{busy() ? t("loading") : t("signIn")}</button>
    <Show when={props.error}><p class="error" role="alert">{props.error}</p></Show>
  </form></main>;
}

function Overview(props: { api: AdminApi }) {
  const [stats, statsActions] = createResource(() => props.api.get<Stats>(`/stats?from=${Date.now() - 24 * 3600000}&to=${Date.now() + 1}&bucket=3600000`));
  return <section class="page"><header><h2>{t("overview")}</h2><button onClick={() => statsActions.refetch()}>{t("refresh")}</button></header>
    <Show when={!stats.loading} fallback={<p class="muted">{t("loading")}</p>}>
      <Show when={stats()} fallback={<p class="error">{t("retry")}</p>}>
        {(data) => <div class="cards"><article><span>{t("uploaded")}</span><strong>{formatBytes(data().uploaded)}</strong></article><article><span>{t("downloaded")}</span><strong>{formatBytes(data().downloaded)}</strong></article><article><span>{t("reports")}</span><strong>{data().reports}</strong></article><article><span>{t("activeDevices")}</span><strong>{data().activeDevices}</strong></article></div>}
      </Show>
    </Show>
  </section>;
}

function Users(props: { api: AdminApi; users: User[] }) {
  const [query, setQuery] = createSignal("");
  const [selected, setSelected] = createSignal<string | null>(null);
  const filtered = createMemo(() => props.users.filter((user) => user.email.toLowerCase().includes(query().toLowerCase())));
  const selectedUser = createMemo(() => props.users.find((user) => user.email === selected()) ?? null);
  const [devices] = createResource(selected, async (email) => email ? (await props.api.get<{ devices: Device[] }>(`/devices?email=${encodeURIComponent(email)}`)).devices : []);
  return <section class="page"><header><h2>{t("users")}</h2><input value={query()} onInput={(event) => setQuery(event.currentTarget.value)} placeholder={t("searchUsers")} /></header>
    <div class="split"><div class="panel user-list"><For each={filtered()} fallback={<p class="muted">{t("noUsers")}</p>}>{(user) => <button classList={{ selected: selected() === user.email }} onClick={() => { setSelected(user.email); }}><span class="avatar">{user.email[0]?.toUpperCase()}</span><span><b>{user.email}</b><small>{user.disabled ? t("disabled") : t("active")} · {t("revision")} {user.revision}</small></span></button>}</For></div>
    <div class="panel detail"><Show when={selectedUser()} fallback={<p class="muted">{t("selectUser")}</p>}>{(user) => <><h3>{user().email}</h3><p class="muted">{t("created")} {formatDate(user().createdAt)} · {t("revision")} {user().revision}</p><h4>{t("devices")}</h4><Show when={!devices.loading} fallback={<p class="muted">{t("loading")}</p>}><table><thead><tr><th>{t("deviceId")}</th><th>{t("lastSeen")}</th><th>{t("status")}</th></tr></thead><tbody><For each={devices()} fallback={<tr><td colspan="3">{t("noDevices")}</td></tr>}>{(device) => <tr><td class="mono">{device.deviceId}</td><td>{formatDate(device.lastSeenAt)}</td><td>{device.revoked ? t("revoked") : t("valid")}</td></tr>}</For></tbody></table></Show></>}</Show></div></div>
  </section>;
}

function Connections(props: { api: AdminApi }) {
  const [page, setPage] = createSignal(0);
  const [data] = createResource(page, (offset) => props.api.get<{ total: number; connections: Connection[] }>(`/connections?limit=25&offset=${offset * 25}`));
  return <section class="page"><header><h2>{t("connections")}</h2></header><div class="panel table-wrap"><Show when={!data.loading} fallback={<p class="muted">{t("loading")}</p>}><table><thead><tr><th>{t("connectionDomain")}</th><th>{t("route")}</th><th>{t("started")}</th><th>{t("uploaded")}</th><th>{t("downloaded")}</th></tr></thead><tbody><For each={data()?.connections} fallback={<tr><td colspan="5">{t("noConnections")}</td></tr>}>{(connection) => <tr><td>{connection.domain}</td><td>{connection.route.join(" → ")}</td><td>{formatDate(connection.startedAt)}</td><td>{formatBytes(connection.uploaded)}</td><td>{formatBytes(connection.downloaded)}</td></tr>}</For></tbody></table></Show></div><nav class="pager"><button disabled={page() === 0} onClick={() => setPage(page() - 1)}>{t("previous")}</button><span>{page() + 1}</span><button disabled={!data() || (page() + 1) * 25 >= (data()?.total ?? 0)} onClick={() => setPage(page() + 1)}>{t("next")}</button></nav></section>;
}

function App() {
  const [token, setToken] = createSignal("");
  const [error, setError] = createSignal("");
  const [users, setUsers] = createSignal<User[]>([]);
  const [route, setRoute] = createSignal(location.hash.replace(/^#\/?/, "") || "overview");
  const api = new AdminApi(token, () => { setToken(""); sessionStorage.removeItem(TOKEN_KEY); });
  const login = async (value: string) => { setError(""); setToken(value); try { const response = await api.get<{ users: User[] }>("/users"); setUsers(response.users); sessionStorage.setItem(TOKEN_KEY, value); } catch (caught) { setToken(""); setError(caught instanceof ApiError ? caught.message : t("invalidToken")); throw caught; } };
  onMount(() => { const saved = sessionStorage.getItem(TOKEN_KEY); if (saved) login(saved).catch(() => undefined); const update = () => setRoute(location.hash.replace(/^#\/?/, "") || "overview"); addEventListener("hashchange", update); });
  createEffect(() => { document.title = t("title"); });
  return <Show when={token()} fallback={<Login onLogin={login} error={error()} />}><div class="app"><aside><div class="brand"><div class="brand-mark small">D</div><b>Dingo</b></div><nav><a href="#/overview">{t("overview")}</a><a href="#/users">{t("users")}</a><a href="#/connections">{t("connections")}</a><a href="#/config">{t("config")}</a></nav><div class="side-bottom"><button onClick={() => language[1](language[0]() === "en" ? "zh" : "en")}>{language[0]() === "en" ? "中文" : "EN"}</button><button onClick={() => { sessionStorage.removeItem(TOKEN_KEY); setToken(""); }}>{t("logout")}</button></div></aside><main class="main"><Show when={route() === "overview"}><Overview api={api} /></Show><Show when={route() === "users"}><Users api={api} users={users()} /></Show><Show when={route() === "connections"}><Connections api={api} /></Show><Show when={route() === "config"}><section class="page"><header><h2>{t("fallback")}</h2></header><div class="panel fallback"><p>{t("legacyHelp")}</p><a class="primary link" href="/admin/legacy/">{t("legacyEditor")}</a></div></section></Show></main></div></Show>;
}

render(() => <App />, document.getElementById("root")!);
