// In-app updates on Android, through native (`Dingo.androidUpdate`, typed by the app's own native module).
//
// Native owns everything that matters: which server the signed feed is read from (never an address from here), the
// signature and checksum checks, the download, and the system installer with its own consent screen. This module only
// asks for the next step and shows the state native reports: idle, checking, current, available, downloading, ready,
// installing, error. A step never starts on its own: a found update waits for the user's yes before it is downloaded,
// and a downloaded one waits for another before the installer takes over (installing ends the app, and the VPN with it).

import { signal, untracked } from "nsh";
import { Dingo } from "dingo-native";
import { t } from "nsh/i18n";

export type AndroidUpdateStep = "check" | "download" | "install" | "cancel" | "status";

export type AndroidUpdateState = "idle" | "checking" | "current" | "available" | "downloading" | "ready" | "installing" | "error";

/** Native's stable reason for an error (or for an install the user turned down); the page words it, never native's English. */
export type AndroidUpdateCode =
  | "unsupportedAction"
  | "signingKey"
  | "serverUrl"
  | "checkFirst"
  | "manifestInvalid"
  | "stagedMissing"
  | "stagedObsolete"
  | "permissionOpened"
  | "permissionRequired"
  | "downloadEmpty"
  | "downloadSize"
  | "downloadHash"
  | "stagedEmpty"
  | "sessionCreate"
  | "sessionCopy"
  | "installPrepare"
  | "confirmMissing"
  | "confirmLaunch"
  | "installCancelled"
  | "installStorage"
  | "installConflict"
  | "installIncompatible"
  | "installInvalid"
  | "installBlocked"
  | "installTimeout"
  | "installFailed"
  | "notInitialized";

const CODES: readonly AndroidUpdateCode[] = [
  "unsupportedAction",
  "signingKey",
  "serverUrl",
  "checkFirst",
  "manifestInvalid",
  "stagedMissing",
  "stagedObsolete",
  "permissionOpened",
  "permissionRequired",
  "downloadEmpty",
  "downloadSize",
  "downloadHash",
  "stagedEmpty",
  "sessionCreate",
  "sessionCopy",
  "installPrepare",
  "confirmMissing",
  "confirmLaunch",
  "installCancelled",
  "installStorage",
  "installConflict",
  "installIncompatible",
  "installInvalid",
  "installBlocked",
  "installTimeout",
  "installFailed",
  "notInitialized",
];

export interface AndroidUpdateInfo {
  state: AndroidUpdateState;
  version: string | null;
  received: number | null;
  total: number | null;
  /** Native's own words for what failed (empty when it gave none); only read with `state` `error`. */
  error: string | null;
  notes: string | null;
  /** Why `error` happened, or why an install was cancelled (state `ready`); `null` when native gave no known reason. */
  code: AndroidUpdateCode | null;
}

const STATES: readonly AndroidUpdateState[] = ["idle", "checking", "current", "available", "downloading", "ready", "installing", "error"];

const IDLE: AndroidUpdateInfo = { state: "idle", version: null, received: null, total: null, error: null, notes: null, code: null };

/** How often native is asked for the state while it checks, downloads or installs. */
const POLL_MS = 1000;

const info = signal<AndroidUpdateInfo>(IDLE);
/** A step is out: its button waits (a reply is on its way, even when the state it brings is the same). */
const stepping = signal(false);
// Each accepted request supersedes earlier replies, even after the new request has finished.
let requestId = 0;
/** The step of the last request that changed the state: a failure is worded for it. */
const lastStep = signal<AndroidUpdateStep>("check");

/** The update's state (reactive). */
export function androidUpdate(): AndroidUpdateInfo {
  return info();
}

/** Whether a step is waiting for native's answer (reactive). */
export function androidUpdateStepping(): boolean {
  return stepping();
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : null;
}

function count(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
}

function codeOf(value: unknown): AndroidUpdateCode | null {
  return CODES.find((c) => c === value) ?? null;
}

/** Native's reply as the page reads it: a state it does not know, or a reply that is no object, is an error. */
export function readReply(reply: unknown): AndroidUpdateInfo {
  if (!reply || typeof reply !== "object") return { ...IDLE, state: "error" };
  const r = reply as Record<string, unknown>;
  const state = STATES.find((s) => s === r.state);
  if (!state) return { ...IDLE, state: "error", error: text(r.error), code: codeOf(r.code) };
  return {
    state,
    version: text(r.version),
    received: count(r.received),
    total: count(r.total),
    error: text(r.error),
    notes: text(r.notes),
    code: codeOf(r.code),
  };
}

/** What `Dingo.androidUpdate` is asked to do and what it answers: one call, any failure of it an error state. */
async function ask(step: AndroidUpdateStep): Promise<AndroidUpdateInfo> {
  try {
    return readReply(await Dingo.androidUpdate(step));
  } catch (error) {
    return { ...IDLE, state: "error", error: error instanceof Error ? text(error.message) : text(error) };
  }
}

/** One step. Steps do not overlap: one asked while another waits is dropped. */
export async function runAndroidUpdate(step: AndroidUpdateStep): Promise<void> {
  if (untracked(stepping)) return;
  const id = ++requestId;
  stepping.set(true);
  try {
    const reply = await ask(step);
    if (id !== requestId) return;
    if (step !== "status" && step !== "cancel") lastStep.set(step);
    info.set(reply);
  } finally {
    if (id === requestId) stepping.set(false);
  }
}

/** Only the newest refresh can publish, and starting a step invalidates every pending refresh. */
export async function refreshAndroidUpdate(): Promise<void> {
  if (untracked(stepping)) return;
  const id = ++requestId;
  const reply = await ask("status");
  if (id === requestId) info.set(reply);
}

/** Whether native is working on its own now: the state is read again until it settles. */
export function isWorking(state: AndroidUpdateState): boolean {
  return state === "checking" || state === "downloading" || state === "installing";
}

/**
 * Reads the state while it changes by itself (checking, downloading, installing) and returns how to stop. It runs
 * only while its caller lives, so nothing polls in the background.
 */
export function followAndroidUpdate(): () => void {
  const timer = setInterval(() => {
    if (isWorking(untracked(info).state)) void refreshAndroidUpdate();
  }, POLL_MS);
  return () => clearInterval(timer);
}

/** A code in the language of the moment (reactive). Written out key by key so every wording is a checked locale key. */
function codeText(code: AndroidUpdateCode): string {
  switch (code) {
    case "unsupportedAction":
      return t("update.code.unsupportedAction");
    case "signingKey":
      return t("update.code.signingKey");
    case "serverUrl":
      return t("update.code.serverUrl");
    case "checkFirst":
      return t("update.code.checkFirst");
    case "manifestInvalid":
      return t("update.code.manifestInvalid");
    case "stagedMissing":
      return t("update.code.stagedMissing");
    case "stagedObsolete":
      return t("update.code.stagedObsolete");
    case "permissionOpened":
      return t("update.code.permissionOpened");
    case "permissionRequired":
      return t("update.code.permissionRequired");
    case "downloadEmpty":
      return t("update.code.downloadEmpty");
    case "downloadSize":
      return t("update.code.downloadSize");
    case "downloadHash":
      return t("update.code.downloadHash");
    case "stagedEmpty":
      return t("update.code.stagedEmpty");
    case "sessionCreate":
      return t("update.code.sessionCreate");
    case "sessionCopy":
      return t("update.code.sessionCopy");
    case "installPrepare":
      return t("update.code.installPrepare");
    case "confirmMissing":
      return t("update.code.confirmMissing");
    case "confirmLaunch":
      return t("update.code.confirmLaunch");
    case "installCancelled":
      return t("update.code.installCancelled");
    case "installStorage":
      return t("update.code.installStorage");
    case "installConflict":
      return t("update.code.installConflict");
    case "installIncompatible":
      return t("update.code.installIncompatible");
    case "installInvalid":
      return t("update.code.installInvalid");
    case "installBlocked":
      return t("update.code.installBlocked");
    case "installTimeout":
      return t("update.code.installTimeout");
    case "installFailed":
      return t("update.code.installFailed");
    case "notInitialized":
      return t("update.code.notInitialized");
  }
}

/**
 * The failure in the language of the moment (reactive). A reason native gave a code for is worded from that code; any
 * other failure is worded for the step that was out when it came, with native's own words after it when it gave some.
 */
export function androidUpdateErrorText(u: AndroidUpdateInfo = info()): string {
  if (u.code) return codeText(u.code);
  switch (lastStep()) {
    case "download":
      return u.error ? t("update.downloadFailed", { message: u.error }) : t("update.downloadFailedPlain");
    case "install":
      return u.error ? t("update.installFailed", { message: u.error }) : t("update.installFailedPlain");
    default:
      return u.error ? t("update.checkFailed", { message: u.error }) : t("update.checkFailedPlain");
  }
}

/**
 * What the section says under its rows (reactive): the failure of an error state, or that an install was turned down.
 * A cancelled install is not an error: the update stays downloaded (`ready`) and its install row is the retry.
 */
export function androidUpdateFooter(u: AndroidUpdateInfo = info()): string | null {
  if (u.state === "error") return androidUpdateErrorText(u);
  if (u.state === "ready" && u.code === "installCancelled") return codeText("installCancelled");
  return null;
}

/** Forgets everything (for tests, and a signed-out client). */
export function resetAndroidUpdate(): void {
  requestId++;
  info.set(IDLE);
  stepping.set(false);
  lastStep.set("check");
}
