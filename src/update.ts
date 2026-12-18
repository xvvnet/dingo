// Signed app updates through `nsh/updater`.
//
// The update source (`"updater"` in nsh.json) and its signature check belong to
// NSH: a manifest with a bad signature rejects `checkForUpdate`. Nothing here
// invents a source: without one configured, the UI says so.

import { appInfo, openUrl, signal, untracked } from "nsh";
import { t } from "nsh/i18n";
import { checkForUpdate, downloadUpdate, installAndRestart, shellInfo, type AppUpdate } from "nsh/updater";
import { currentLanguage } from "./language";

export type UpdateState =
  | { kind: "idle" }
  | { kind: "checking" }
  /** No update source in nsh.json, or this run cannot update (a development run). */
  | { kind: "unconfigured" }
  | { kind: "latest"; version: string }
  | { kind: "available"; update: AppUpdate }
  | { kind: "downloading"; update: AppUpdate; received: number; total: number | null }
  | { kind: "downloaded"; update: AppUpdate }
  | { kind: "installing"; update: AppUpdate }
  /** What failed and the system's own words for why (empty when it gave none); read the text with `updateErrorText`. */
  | { kind: "error"; reason: UpdateFailure; detail: string };

export type UpdateFailure = "check" | "download" | "install" | "open";

const state = signal<UpdateState>({ kind: "idle" });

/** The update flow's state (reactive). */
export function updateState(): UpdateState {
  return state();
}

/** The version of the installed app, for display. */
export function currentVersion(): string {
  return shellInfo().version ?? appInfo().version ?? t("update.dev");
}

/** Whether this build has an update source and can run updates: `shellInfo().version` is null without `"updater"` in nsh.json and in development runs. */
export function updatesConfigured(): boolean {
  return shellInfo().version != null;
}

function failed(reason: UpdateFailure, error: unknown): UpdateState {
  const message = error instanceof Error ? error.message : typeof error === "string" ? error : "";
  return { kind: "error", reason, detail: message.trim() };
}

/** The failure in the language of the moment (reactive: it follows a language change). */
export function updateErrorText(u: Extract<UpdateState, { kind: "error" }>): string {
  switch (u.reason) {
    case "open":
      return t("update.openFailed", { url: u.detail });
    case "check":
      return u.detail ? t("update.checkFailed", { message: u.detail }) : t("update.checkFailedPlain");
    case "download":
      return u.detail ? t("update.downloadFailed", { message: u.detail }) : t("update.downloadFailedPlain");
    case "install":
      return u.detail ? t("update.installFailed", { message: u.detail }) : t("update.installFailedPlain");
  }
}

function busyNow(): boolean {
  const kind = state().kind;
  return kind === "checking" || kind === "downloading" || kind === "installing";
}

/** Asks the configured source for a newer, signed version. */
export async function checkUpdate(): Promise<void> {
  if (busyNow()) return;
  if (!updatesConfigured()) {
    state.set({ kind: "unconfigured" });
    return;
  }
  state.set({ kind: "checking" });
  try {
    const update = await checkForUpdate({ locale: untracked(currentLanguage) === "zh" ? "zh-CN" : "en" });
    state.set(update ? { kind: "available", update } : { kind: "latest", version: currentVersion() });
  } catch (error) {
    state.set(failed("check", error));
  }
}

/** Downloads the update found; where the app cannot install itself, opens its download page instead. */
export async function downloadFoundUpdate(): Promise<void> {
  const now = state();
  if (now.kind !== "available") return;
  const { update } = now;
  if (!update.canInstall) {
    const { opened } = await openUrl(update.url);
    if (!opened) state.set({ kind: "error", reason: "open", detail: update.url });
    return;
  }
  state.set({ kind: "downloading", update, received: 0, total: null });
  try {
    await downloadUpdate((progress) => {
      state.set({ kind: "downloading", update, received: progress.received, total: progress.total ?? null });
    });
    state.set({ kind: "downloaded", update });
  } catch (error) {
    state.set(failed("download", error));
  }
}

/** Replaces the app with the downloaded update and restarts it (this run quits, so it settles only on failure). */
export async function installDownloadedUpdate(): Promise<void> {
  const now = state();
  if (now.kind !== "downloaded") return;
  state.set({ kind: "installing", update: now.update });
  try {
    await installAndRestart();
  } catch (error) {
    state.set(failed("install", error));
  }
}
