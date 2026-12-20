// The reactive controller between the UI and the Rust module (`ext/dingo-native`).
//
// All state lives in native; this file holds a read-only mirror of its last
// Snapshot, plus `busy` for user actions. No tokens, configs or passwords are
// kept here: `login` forwards the password once and drops it.

import { signal, untracked } from "nsh";
import { t } from "nsh/i18n";
import { Dingo, type Request as NativeRequest, type Response as NativeResponse } from "dingo-native";
import { currentLanguage } from "./language";
import type { TunnelState } from "./format";
import { flowDetail, record, type FlowRow, type Hour, type Sample } from "./telemetry";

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

const current = signal<Snapshot & ServerInfo>(EMPTY);
const loaded = signal(false);
const running = signal(0);

/** Bumped when a user action starts and when it ends: a status poll that began before either is stale. */
let epoch = 0;
/** The newest user action: only its result is shown (a cancelled connect's late answer is not). */
let newest = 0;
let connecting = false;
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
let own: { message: Message; text: string } | null = null;

/** The last state native reported (reactive). The client's own errors read in the current language. */
export function snapshot(): Snapshot & ServerInfo {
  const s = current();
  return own && s.error === own.text ? { ...s, error: say(own.message) } : s;
}

/** Whether a user action (login, toggle, logout, sync, setServer, ...) is running (reactive). */
export function busy(): boolean {
  return running() > 0;
}

/** Whether the first snapshot arrived (reactive), even if it carries an error. */
export function ready(): boolean {
  return loaded();
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0;
}

/** The most connection rows native may send, and the oldest hour it may name, as far as the UI keeps them. */
const MAX_FLOWS = 2000;
const MAX_HOURS = 24 * 36;
const MAX_TEXT = 256;
/** A server address may be up to 2048 bytes, so it is never cut at MAX_TEXT. */
const MAX_URL = 2048;

function clip(value: unknown, max = MAX_TEXT): string {
  return typeof value === "string" ? Array.from(value).slice(0, max).join("") : "";
}

/** `hours` from native: oldest first, one entry per hour. Anything that is not a list reads as absent. */
function parseHours(value: unknown): Hour[] | null {
  if (!Array.isArray(value)) return null;
  const byHour = new Map<number, Hour>();
  for (const item of value) {
    if (typeof item !== "object" || item === null) continue;
    const h = item as Record<string, unknown>;
    const at = count(h.at);
    if (at <= 0) continue;
    byHour.set(at, { at, uploaded: count(h.uploaded), downloaded: count(h.downloaded) });
  }
  return [...byHour.values()].sort((a, b) => a.at - b.at).slice(-MAX_HOURS);
}

/** `flows` from native, in the order it sent them (newest first). Rows without an id are dropped. */
function parseFlows(value: unknown): FlowRow[] | null {
  if (!Array.isArray(value)) return null;
  const rows: FlowRow[] = [];
  for (const item of value) {
    if (rows.length >= MAX_FLOWS) break;
    if (typeof item !== "object" || item === null) continue;
    const f = item as Record<string, unknown>;
    const id = text(f.id);
    if (id === null) continue;
    rows.push({
      id: clip(id),
      startedAt: count(f.startedAt),
      endedAt: count(f.endedAt),
      domain: clip(f.domain),
      rule: clip(f.rule),
      policy: clip(f.policy),
      outbound: clip(f.outbound),
      uploaded: count(f.uploaded),
      downloaded: count(f.downloaded),
      count: Math.max(1, Math.floor(count(f.count))),
      ...flowDetail(f),
    });
  }
  return rows;
}

/** What `parse` reads besides the Snapshot: native's own traffic history, absent from older builds. */
type Extras = Pick<Sample, "activeTcp" | "hours" | "flows" | "partial">;

interface Parsed {
  snapshot: Snapshot & ServerInfo;
  /** Null when native's answer was unusable: nothing is recorded from it. */
  extras: Extras | null;
}

function invalid(message: Message): Parsed {
  return { snapshot: { ...untracked(current), error: claim(message) }, extras: null };
}

/** Marks `message` as the client's own and returns its text. */
function claim(message: Message): string {
  const text = untracked(() => say(message));
  own = { message, text };
  return text;
}

/** Validates what native returned. Anything unrecognizable becomes an error, never a fake state. */
function parse(response: NativeResponse): Parsed {
  if (response.kind !== "snapshot") return invalid({ key: "err.invalid" });
  const d = response.snapshot;
  const state = STATES.includes(d.state as TunnelState) ? (d.state as TunnelState) : null;
  if (state === null) {
    return invalid({ key: "err.invalidState" });
  }
  const connectedAt = typeof d.connectedAt === "number" && Number.isFinite(d.connectedAt) && d.connectedAt > 0 ? d.connectedAt : null;
  return {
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
      error: text(d.error),
      serverUrl: typeof d.serverUrl === "string" ? clip(d.serverUrl.trim(), MAX_URL) : "",
      serverKey: typeof d.serverKey === "string" ? clip(d.serverKey.trim()) : "",
      hasDefaultServer: d.hasDefaultServer === true,
      isCustomServer: d.isCustomServer === true,
    },
    extras: {
      activeTcp: d.activeTcp === undefined ? null : Math.floor(count(d.activeTcp)),
      hours: parseHours(d.hours),
      flows: parseFlows(d.flows),
      partial: d.partial === true,
    },
  };
}

function failure(error: unknown): Snapshot & ServerInfo {
  const message = error instanceof Error ? error.message : typeof error === "string" ? error : "";
  return { ...untracked(current), error: claim(message.trim() !== "" ? { key: "err.bridge", message } : { key: "err.bridgeNoDetail" }) };
}

type ControlRequest = Exclude<NativeRequest, { action: "discoverServer" | "productInfo" | "scanSetupLink" }>;

async function send(request: NativeRequest): Promise<Parsed> {
  try {
    // `locale` tells native which language to write its own messages in.
    const locale = untracked(currentLanguage);
    return parse(await Dingo.request({ ...request, locale }));
  } catch (error) {
    return { snapshot: failure(error), extras: null };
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

function apply({ snapshot: next, extras }: Parsed, poll: boolean): void {
  current.set(settle(next, poll));
  loaded.set(true);
  if (extras) record({ account: next.account, state: next.state, uploaded: next.uploaded, downloaded: next.downloaded, connectedAt: next.connectedAt, ...extras });
}

/** Polls native once. Overlapping calls share one request; a result overtaken by a user action is dropped. */
export function refresh(): Promise<void> {
  if (polling) return polling;
  const started = epoch;
  const run = (async () => {
    const parsed = await send({ action: "status" });
    let next = parsed.snapshot;
    // Between pressing connect and the tunnel coming up NetworkExtension may still say
    // disconnected, or a status poll may carry the previous attempt's error. The active
    // user action owns this intermediate window. A real failure is applied by `act` after
    // the connect request completes.
    const connectInProgress = connecting || untracked(current).state === "connecting";
    if (connectInProgress && (next.state === "disconnected" || next.state === "error")) {
      next = { ...next, state: "connecting", error: null };
    }
    if (started === epoch || !untracked(loaded)) apply({ ...parsed, snapshot: next }, true);
  })();
  polling = run.finally(() => {
    polling = null;
  });
  return polling;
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
  // The user asked to connect: say so until native answers, instead of showing a dead switch.
  current.set({ ...before, error: null, state: request.action === "connect" && before.state !== "connected" ? "connecting" : before.state });
  if (request.action === "connect") connecting = true;
  if (cancel) cancelling = true;
  try {
    const next = await send(request);
    if (mine !== newest) return false;
    apply(next, false);
    return next.extras !== null && next.snapshot.error === null;
  } finally {
    epoch += 1;
    if (request.action === "connect") connecting = false;
    if (cancel) cancelling = false;
    running.update((n) => n - 1);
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
    await Promise.race([send({ action: "disconnect" }).then((next) => apply(next, false)), late]);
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
