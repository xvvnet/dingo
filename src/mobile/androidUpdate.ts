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

export interface AndroidUpdateInfo {
  state: AndroidUpdateState;
  version: string | null;
  received: number | null;
  total: number | null;
  /** Native's own words for what failed (empty when it gave none); only read with `state` `error`. */
  error: string | null;
  notes: string | null;
}

const STATES: readonly AndroidUpdateState[] = ["idle", "checking", "current", "available", "downloading", "ready", "installing", "error"];

const IDLE: AndroidUpdateInfo = { state: "idle", version: null, received: null, total: null, error: null, notes: null };

/** How often native is asked for the state while it checks, downloads or installs. */
const POLL_MS = 1000;

const info = signal<AndroidUpdateInfo>(IDLE);
/** A step is out: its button waits (a reply is on its way, even when the state it brings is the same). */
const stepping = signal(false);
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

/** Native's reply as the page reads it: a state it does not know, or a reply that is no object, is an error. */
export function readReply(reply: unknown): AndroidUpdateInfo {
  if (!reply || typeof reply !== "object") return { ...IDLE, state: "error" };
  const r = reply as Record<string, unknown>;
  const state = STATES.find((s) => s === r.state);
  if (!state) return { ...IDLE, state: "error", error: text(r.error) };
  return {
    state,
    version: text(r.version),
    received: count(r.received),
    total: count(r.total),
    error: text(r.error),
    notes: text(r.notes),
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
  stepping.set(true);
  try {
    const reply = await ask(step);
    if (step !== "status" && step !== "cancel") lastStep.set(step);
    info.set(reply);
  } finally {
    stepping.set(false);
  }
}

/** Reads the state again, with no step out; a reply that comes while a step waits is the older one and is dropped. */
export async function refreshAndroidUpdate(): Promise<void> {
  if (untracked(stepping)) return;
  const reply = await ask("status");
  if (!untracked(stepping)) info.set(reply);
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

/** The failure in the language of the moment (reactive), worded for the step that was out when it came. */
export function androidUpdateErrorText(u: AndroidUpdateInfo = info()): string {
  switch (lastStep()) {
    case "download":
      return u.error ? t("update.downloadFailed", { message: u.error }) : t("update.downloadFailedPlain");
    case "install":
      return u.error ? t("update.installFailed", { message: u.error }) : t("update.installFailedPlain");
    default:
      return u.error ? t("update.checkFailed", { message: u.error }) : t("update.checkFailedPlain");
  }
}

/** Forgets everything (for tests, and a signed-out client). */
export function resetAndroidUpdate(): void {
  info.set(IDLE);
  stepping.set(false);
  lastStep.set("check");
}
