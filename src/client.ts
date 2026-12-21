// The reactive controller between the UI and the Rust module (`ext/dingo-native`).
//
// All state lives in native; this file holds a read-only mirror of its last
// Snapshot, plus `busy` for user actions. No tokens, configs or passwords are
// kept here: `login` forwards the password once and drops it.

import { computed, effect, platform, signal, untracked } from "nsh";
import { t } from "nsh/i18n";
import { Dingo, type NativeSnapshot, type Request as NativeRequest, type Response as NativeResponse } from "dingo-native";
import { currentLanguage } from "./language";
import type { TunnelState } from "./format";
import { createGate, isPermanent, shallowEqual, stampOf, type Origin, type Stamp, type Verdict } from "./replies";
import { clip, count, MAX_URL, readLists, scopeOf, text, type Held } from "./readings";
import { record, recordTraffic, resetTrafficBaseline, TRAFFIC_INTERVAL_MS, type FlowRow, type Hour, type Sample } from "./telemetry";

export interface Snapshot {
  configured: boolean;
  account: string | null;
  state: TunnelState;
  /** Session totals in bytes. */
  uploaded: number;
  downloaded: number;
  /** Unix milliseconds. */
  connectedAt: number | null;
  revision: number;
  reporting: boolean;
  /** Opt-in TCP connection diagnostics, independent of `reporting`. Missing from native means off. */
  diagnostics: boolean;
  error: string | null;
}

/** Which service native uses: read with every Snapshot, kept apart so plain Snapshots (tray, tests) stay as they were. */
export interface ServerInfo {
  /** The service in use (empty when none) and its Ed25519 public key, standard base64. */
  serverUrl: string;
  serverKey: string;
  /** The build or environment names a service; `isCustomServer`: the user chose another one over it. */
  hasDefaultServer: boolean;
  isCustomServer: boolean;
}

const EMPTY: Snapshot & ServerInfo = {
  configured: false,
  account: null,
  state: "disconnected",
  uploaded: 0,
  downloaded: 0,
  connectedAt: null,
  revision: 0,
  reporting: false,
  diagnostics: false,
  error: null,
  serverUrl: "",
  serverKey: "",
  hasDefaultServer: false,
  isCustomServer: false,
};

const STATES: readonly TunnelState[] = ["disconnected", "connecting", "connected", "disconnecting", "error"];

// An equal snapshot is not a change: a poll that brings nothing new wakes nobody.
const current = signal<Snapshot & ServerInfo>(EMPTY, { equals: shallowEqual });
const loaded = signal(false);
const running = signal(0);
const working = computed(() => running() > 0);

/** Which replies of native may still change what is shown (see replies.ts). */
const gate = createGate();
/**
 * Retain the previous lists so unchanged rows keep their identity. `held`: the list state native named with them,
 * when the reply they came from named one: the only id a status request may send, so that native leaves out the
 * lists that are equal to these. Anything shown from a reply that named none leaves nothing held.
 */
const kept: { hours: Hour[] | null; flows: FlowRow[] | null; held: Held | null } = { hours: null, flows: null, held: null };

/** Bumped when a user action starts and when it ends: a status poll that began before either is stale. */
let epoch = 0;
/** Counts the polls started: only the newest one's answer counts once another was started on purpose. */
let pollSeq = 0;
/** The newest user action: only its result is shown (a cancelled connect's late answer is not). */
let newest = 0;
let connecting = false;
/** Polls in a row that showed "connecting" over a "disconnected" or failed answer with no action of ours running. */
let hidden = 0;
/** How many such polls the end of an action's window may still hide (about ten seconds at the 2 s cadence). */
const HIDE_LIMIT = 5;
let cancelling = false;
let polling: Promise<void> | null = null;

/** An error stays on screen at least this long (more for longer text), whatever the next poll says. */
const ERROR_MIN_MS = 8_000;
const ERROR_PER_CHAR_MS = 150;
const ERROR_MAX_MS = 30_000;
let held: { message: string; timer: ReturnType<typeof setTimeout> } | null = null;

/** A message of the client's own: shown in the language of the moment, so switching language rewrites it. */
type Message = { key: "err.invalid" | "err.invalidState" | "err.bridge" | "err.bridgeNoDetail" | "err.credentials"; message?: string };

function say(m: Message): string {
  switch (m.key) {
    case "err.bridge":
      return t("err.bridge", { message: m.message ?? "" });
    case "err.invalid":
      return t("err.invalid");
    case "err.invalidState":
      return t("err.invalidState");
    case "err.bridgeNoDetail":
      return t("err.bridgeNoDetail");
    case "err.credentials":
      return t("err.credentials");
  }
}

/** The client's own error now on screen, with the text it had when it was set (how to tell it from native's). */
const own = signal<{ message: Message; text: string } | null>(null);

const shown = computed(
  () => {
    const s = current();
    const mine = own();
    return mine && s.error === mine.text ? { ...s, error: say(mine.message) } : s;
  },
  { equals: shallowEqual },
);

/** The last state native reported (reactive). The client's own errors read in the current language. */
export function snapshot(): Snapshot & ServerInfo {
  return shown();
}

/** Whether a user action (login, toggle, logout, sync, setServer, ...) is running (reactive). */
export function busy(): boolean {
  return working();
}

/** Whether native has supplied session state (reactive). */
export function ready(): boolean {
  return loaded();
}

/** What a reply carries besides the Snapshot: native's own traffic history, absent from older builds. */
type Extras = Pick<Sample, "activeTcp" | "hours" | "flows" | "partial">;

/**
 * A reply of native, read. `raw` is kept so that the hours and connections, the bulk of it, are read only for a
 * reply that is shown.
 */
type Parsed =
  | { ok: true; snapshot: Snapshot & ServerInfo; raw: NativeSnapshot; stamp: Stamp; asked: number | null }
  /** Native's answer was unusable: only this error is shown, on whatever state is shown by then. */
  | { ok: false; message: Message };

/** Marks `message` as the client's own and returns its text. */
function claim(message: Message): string {
  const text = untracked(() => say(message));
  own.set({ message, text });
  return text;
}

/** Validates what native returned. Anything unrecognizable becomes an error, never a fake state. */
function parse(response: NativeResponse, asked: number | null): Parsed {
  if (response.kind !== "snapshot") return { ok: false, message: { key: "err.invalid" } };
  const d = response.snapshot;
  const state = STATES.includes(d.state as TunnelState) ? (d.state as TunnelState) : null;
  if (state === null) return { ok: false, message: { key: "err.invalidState" } };
  const stamp = stampOf(d);
  const error = text(d.error);
  // A typed IPC failure is still a failure when the bridge omits its description.
  if (stamp.sessionEpoch === 0 && stamp.errorKind !== null && stamp.errorKind !== "staleSession" && error === null) {
    return { ok: false, message: { key: "err.bridgeNoDetail" } };
  }
  const connectedAt = typeof d.connectedAt === "number" && Number.isFinite(d.connectedAt) && d.connectedAt > 0 ? d.connectedAt : null;
  return {
    ok: true,
    stamp,
    asked,
    raw: d,
    snapshot: {
      configured: d.configured === true,
      account: text(d.account),
      state,
      uploaded: count(d.uploaded),
      downloaded: count(d.downloaded),
      connectedAt: state === "connected" || state === "disconnecting" ? connectedAt : null,
      revision: Math.floor(count(d.revision)),
      reporting: d.reporting === true,
      diagnostics: d.diagnostics === true,
      // Session-scoped cancellation acknowledges a stop. Android consent failures carry no session.
      error: stamp.errorKind === "cancelled" && stamp.sessionEpoch > 0 ? null : error,
      serverUrl: typeof d.serverUrl === "string" ? clip(d.serverUrl.trim(), MAX_URL) : "",
      serverKey: typeof d.serverKey === "string" ? clip(d.serverKey.trim()) : "",
      hasDefaultServer: d.hasDefaultServer === true,
      isCustomServer: d.isCustomServer === true,
    },
  };
}

/**
 * The hours and connections of a reply that is shown; those equal to the ones shown before are those very lists,
 * and those native left out as equal to what was held are not read at all. Null: native left lists out that are
 * not what is held, so the reply cannot be shown (nothing is held then, and the next poll asks for everything).
 */
function readExtras(parsed: Parsed & { ok: true }): Extras | null {
  const d = parsed.raw;
  const { account, serverUrl, serverKey } = parsed.snapshot;
  const lists = readLists(d, kept, parsed.asked, kept.held, scopeOf(account, serverUrl, serverKey, parsed.stamp.sessionEpoch), parsed.stamp.sessionEpoch);
  if (lists === null) {
    kept.held = null;
    return null;
  }
  kept.hours = lists.hours;
  kept.flows = lists.flows;
  kept.held = lists.held;
  return {
    activeTcp: d.activeTcp === undefined ? null : Math.floor(count(d.activeTcp)),
    hours: lists.hours,
    flows: lists.flows,
    partial: d.partial === true,
  };
}

function failure(error: unknown): Message {
  const message = error instanceof Error ? error.message : typeof error === "string" ? error : "";
  return message.trim() !== "" ? { key: "err.bridge", message } : { key: "err.bridgeNoDetail" };
}

type ControlRequest = Exclude<NativeRequest, { action: "discoverServer" | "productInfo" | "scanSetupLink" }>;

/** `asked`: the list state a status request names as held (none for any other request). */
async function send(request: NativeRequest, asked: number | null = null): Promise<Parsed> {
  try {
    // `locale` tells native which language to write its own messages in.
    const locale = untracked(currentLanguage);
    return parse(await Dingo.request({ ...request, locale }), asked);
  } catch (error) {
    return { ok: false, message: failure(error) };
  }
}

function release(): void {
  if (held) clearTimeout(held.timer);
  held = null;
}

/** Keeps `message` readable: native clears its error on the next poll, which would erase it within two seconds. */
function hold(message: string): void {
  release();
  const ms = Math.min(ERROR_MAX_MS, ERROR_MIN_MS + Array.from(message).length * ERROR_PER_CHAR_MS);
  const timer = setTimeout(() => {
    if (held?.timer !== timer) return;
    held = null;
    if (untracked(current).error === message) current.set({ ...untracked(current), error: null });
  }, ms);
  held = { message, timer };
}

/** Shows an error of the client's own (a rejected input) and keeps it readable. */
function show(message: Message): void {
  const text = claim(message);
  hold(text);
  current.set({ ...untracked(current), error: text });
}

/** Shows `error` on the state that is shown now, which is not replaced: a reply that failed, or came too late to say more. */
function surface(error: string): void {
  if (untracked(loaded) && held?.message !== error) hold(error);
  current.set({ ...untracked(current), error });
}

/** What to show for a snapshot: a fresh error is held; a poll that no longer carries it keeps the held one while the tunnel is down. */
function settle(next: Snapshot & ServerInfo, poll: boolean): Snapshot & ServerInfo {
  if (next.error) {
    if (held?.message !== next.error) hold(next.error);
    return next;
  }
  if (poll && held && (next.state === "disconnected" || next.state === "error")) return { ...next, error: held.message };
  release();
  return next;
}

/**
 * Shows a reply of native, unless it is older than what was shown (see `Gate`). Returns what became of it: only
 * `take` replaced the state, `drop` showed nothing at all (the caller reads again). An unusable answer replaces
 * nothing but its error, unless it is the answer of an action that began under a session that has changed since
 * (`since`: the gate's session at that start): then it is old too.
 */
function apply(parsed: Parsed, origin: Origin, since?: number): Verdict {
  const sessionChanged = since !== undefined && gate.session() !== since;
  if (!parsed.ok) {
    if (sessionChanged) return "drop";
    surface(claim(parsed.message));
    return "keep";
  }
  // A terminated worker can only report the request id. Its failure belongs to the session that started it.
  if (sessionChanged && parsed.stamp.sessionEpoch === 0 && parsed.snapshot.error !== null) return "drop";
  const verdict = gate.check(parsed.stamp, origin, parsed.snapshot.error !== null);
  if (verdict === "drop") return verdict;
  let next = parsed.snapshot;
  if (verdict === "keep") {
    if (next.error !== null) surface(next.error);
    return verdict;
  }
  // Lists native left out are only those this client holds: any other reply is old news, read again.
  const extras = readExtras(parsed);
  if (extras === null) return "drop";
  const before = untracked(current);
  const advanced = gate.commit(parsed.stamp);
  // Another session, account or service (or key): what was said about the one before is not said about this one.
  const sameSession = !advanced && next.account === before.account && next.serverUrl === before.serverUrl && next.serverKey === before.serverKey;
  if (origin === "poll") {
    // Between pressing connect and the tunnel coming up NetworkExtension may still say disconnected, or a status
    // poll may carry the previous attempt's error. The active user action owns this intermediate window, and after
    // it ends (the tunnel still coming up) only a few polls may be hidden: a real failure is applied by `act`
    // after the connect request completes, and a permanent one (revoked, expired, signed out...), a session that
    // changed, or a failure that outlasts the window, is never hidden.
    const connectInProgress = connecting || (before.state === "connecting" && hidden < HIDE_LIMIT);
    const down = next.state === "disconnected" || next.state === "error";
    // Android reports OS VPN revocation as a disconnected tunnel with an engine error.
    // The account stays signed in, so there is no session change to end the window.
    const vpnRevoked = platform.os === "android" && next.state === "disconnected" && next.error !== null && parsed.stamp.errorKind === "engine";
    if (connectInProgress && down && sameSession && !vpnRevoked && !isPermanent(parsed.stamp.errorKind)) {
      next = { ...next, state: "connecting", error: null };
      if (!connecting) hidden += 1;
    } else {
      hidden = 0;
    }
  } else {
    hidden = 0;
  }
  if (!next.error && !sameSession) release();
  current.set(settle(next, origin === "poll"));
  loaded.set(true);
  record({
    account: next.account,
    scope: `${next.serverUrl}\n${next.serverKey}`,
    epoch: parsed.stamp.sessionEpoch,
    state: next.state,
    uploaded: next.uploaded,
    downloaded: next.downloaded,
    connectedAt: next.connectedAt,
    ...extras,
  });
  return verdict;
}

/** Keep the sampler tied to the visible tunnel, independent of the two-second status poll. */
export function useTraffic(visible: () => boolean): void {
  const tunnel = computed(() => {
    const s = current();
    return visible() && s.account && s.state === "connected" ? s.connectedAt : null;
  });
  effect(() => {
    const connectedAt = tunnel();
    if (connectedAt === null) return;
    let active = true;
    let pending = false;
    async function read(): Promise<void> {
      if (pending) return;
      const started = epoch;
      const sentAt = Date.now();
      pending = true;
      try {
        const sample = await Dingo.traffic();
        if (!active || !sample || epoch !== started || sample.connectedAt !== connectedAt) return;
        if (Date.now() - sentAt < TRAFFIC_INTERVAL_MS) recordTraffic(sample);
      } catch {
        // A missing or unavailable sampler leaves the status-based measurement in charge.
      } finally {
        pending = false;
      }
    }
    void read();
    const timer = setInterval(() => void read(), TRAFFIC_INTERVAL_MS);
    return () => {
      active = false;
      clearInterval(timer);
      resetTrafficBaseline();
    };
  });
}

/**
 * Polls native once. Overlapping calls share one request; a result overtaken by a user action, or by a newer
 * request native has answered, is dropped. `fresh` starts a request even while one is out (the app came back to
 * the front, and what that one was asked before is old): it alone answers then.
 */
export function refresh(options: { fresh?: boolean } = {}): Promise<void> {
  if (polling && !options.fresh) return polling;
  const seq = ++pollSeq;
  const started = epoch;
  const run = (async () => {
    // Only a list state that was adopted is named: native leaves out the lists equal to it.
    const asked = kept.held?.id ?? null;
    const parsed = await send(asked === null ? { action: "status" } : { action: "status", baseline: asked }, asked);
    if (seq !== pollSeq) return;
    if (started === epoch || !untracked(loaded)) apply(parsed, "poll");
  })();
  const mine: Promise<void> = run.finally(() => {
    if (polling === mine) polling = null;
  });
  polling = mine;
  return mine;
}

/**
 * Runs one user action at a time; later presses while one runs are ignored.
 * The one exception is cancelling a connect that is still running. The old error clears first.
 */
async function act(request: ControlRequest): Promise<boolean> {
  const cancel = request.action === "disconnect" && connecting;
  if (cancel ? cancelling : untracked(busy)) return false;
  const mine = ++newest;
  epoch += 1;
  running.update((n) => n + 1);
  release();
  const before = untracked(current);
  hidden = 0;
  const since = gate.session();
  // The user asked to connect: say so until native answers, instead of showing a dead switch.
  current.set({ ...before, error: null, state: request.action === "connect" && before.state !== "connected" ? "connecting" : before.state });
  if (request.action === "connect") connecting = true;
  if (cancel) cancelling = true;
  let reconcile = false;
  try {
    const next = await send(request);
    if (mine !== newest) return false;
    // An answer older than what a poll showed meanwhile leaves that state alone (its error still shows): read again.
    const verdict = apply(next, "action", since);
    // Roll back only the optimistic state when the bridge supplied no session.
    // A poll may already have confirmed the connection or changed the account.
    if (verdict === "keep" && request.action === "connect" && (!next.ok || next.stamp.sessionEpoch === 0)) {
      const now = untracked(current);
      if (now.state === "connecting") current.set({ ...now, state: before.state });
    }
    reconcile = verdict !== "take";
    // An answer of a session that is gone is no success to navigate on.
    return verdict !== "drop" && next.ok && next.snapshot.error === null;
  } finally {
    epoch += 1;
    if (request.action === "connect") connecting = false;
    if (cancel) cancelling = false;
    running.update((n) => n - 1);
    if (reconcile) void refresh({ fresh: true });
  }
}

/** Signs in with the operator's endpoint. Empty fields are rejected locally. */
export async function login(email: string, password: string): Promise<void> {
  const trimmed = email.trim();
  if (trimmed === "" || password === "") {
    show({ key: "err.credentials" });
    return;
  }
  await act({ action: "login", email: trimmed, password });
}

/** Connects when idle or failed; disconnects (or cancels a connect in progress) when connecting or connected. */
export async function toggle(): Promise<void> {
  const state = untracked(current).state;
  if (state === "disconnecting") return;
  await act({ action: state === "connected" || state === "connecting" ? "disconnect" : "connect" });
}

/**
 * Disconnects before the app exits: sent at once, whatever action is running (a connect in progress is
 * cancelled), and given up after `timeoutMs` so that quitting never hangs on it. Nothing to do while the
 * tunnel is down without an error.
 */
export async function disconnectForQuit(timeoutMs = 8_000): Promise<void> {
  const s = untracked(current);
  if (s.state === "disconnected" && !connecting) return;
  // Polls that started before this must not show a state from before it.
  epoch += 1;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, timeoutMs);
  });
  try {
    await Promise.race([send({ action: "disconnect" }).then((next) => void apply(next, "action")), late]);
  } finally {
    clearTimeout(timer);
  }
}

/** Signs out, revoking the device token and disconnecting. */
export async function logout(): Promise<void> {
  await act({ action: "logout" });
}

/** Fetches the newest signed configuration now. */
export async function sync(): Promise<void> {
  await act({ action: "sync" });
}

/** Opt-in: sends each interval's start and end, its uploaded and downloaded bytes and the config revision. Off by default. */
export async function setReporting(enabled: boolean): Promise<void> {
  await act({ action: "reporting", enabled });
}

/** Opt-in, independent of `setReporting`: sends finished TCP connections' time, domain, bytes and route. Off by default. */
export async function setDiagnostics(enabled: boolean): Promise<void> {
  await act({ action: "diagnostics", enabled });
}

/**
 * How the user came to trust a service, kept with the local pin (`pinnedBy` in native storage):
 * `manual`: typed in; `link`: a setup link (scanned, pasted or opened from the system); `discovered`: the key was
 * read from the address itself and the user confirmed it. A discovered key never replaces an existing pin by itself.
 */
export type ServerSource = "manual" | "link" | "discovered";

/**
 * Saves `url` and `publicKey` as the service, after the user confirmed. Native signs out when it changes. True when
 * native took it. `source` defaults to `manual`, which is left out of the request: callers that do not say how the
 * key was obtained are sent exactly as before, and an unknown value counts as manual.
 */
export async function setServer(url: string, publicKey: string, source: ServerSource = "manual"): Promise<boolean> {
  return act(source === "link" || source === "discovered" ? { action: "setServer", url, publicKey, source } : { action: "setServer", url, publicKey });
}

/** Drops the user's service for the build's own, after the user confirmed. True when native took it. */
export async function resetServer(): Promise<boolean> {
  return act({ action: "resetServer" });
}

/** Clears the shown error locally. */
export function dismissError(): void {
  release();
  if (untracked(current).error === null) return;
  current.set({ ...untracked(current), error: null });
}
