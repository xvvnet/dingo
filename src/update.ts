// Signed app updates through `nsh/updater`.
//
// The update source (`"updater"` in nsh.json) and its signature check belong to
// NSH: a manifest with a bad signature rejects `checkForUpdate`. Nothing here
// invents a source: without one configured, the UI says so.
//
// An update is the whole signed app (native shell and UI together), so there is one
// path for everything. On Windows, Dingo lives under Program Files with a service, so NSH can only check and verify:
// the signed Windows package (the `.zip` of the setup program, or `Dingo-<version>-windows-x64-setup.exe` itself) is
// fetched by native (`Dingo.windowsUpdate`, unelevated) and installed by the elevated helper, which never touches the
// network, through the same states below. Settings can check by hand. Besides that `startAutoUpdate`
// checks quietly after launch and then every few hours, and downloads a release it
// finds in the background; only the restart that installs it waits for the user's
// yes, because restarting stops the VPN. Every step goes through the one `state`,
// and nothing starts while another step is running.
//
// Where updates come from, on every desktop platform: with a Dingo server set up, the update manifest is that server's
// copy of the official feed (`proxiedFeed`), and native routes the manifest signature and the official release package
// the signed manifest names through the same server (`dingo-core`'s `update_proxy`) and nowhere else. A server that
// cannot answer, or a feed that fails its signature, is an error shown as such: there is no second attempt at the
// official feed. Only without a server is the official GitHub release feed asked. The server only relays the original
// files; the manifest signature, the package SHA-256 and the package checks are the same either way.

import { appInfo, openUrl, platform, signal, untracked } from "nsh";
import { Dingo } from "dingo-native";
import { t } from "nsh/i18n";
import { checkForUpdate, downloadUpdate, installAndRestart, shellInfo, type AppUpdate } from "nsh/updater";
import { ready, snapshot } from "./client";
import { currentLanguage } from "./language";
import { quitApp } from "./lifecycle";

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

/** The first quiet check waits, so a launch settles (and the tunnel comes up) before the network is used for it. */
const FIRST_CHECK_MS = 15_000;
/** Then the app asks again this often while it stays open. */
const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;

/** The version whose restart prompt the user put off ("Later"): it stays out of the way until the next launch. */
const postponed = signal<string | null>(null);
/** The restart prompt itself ran the last step, so what fails there is told there too. */
const fromNotice = signal(false);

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

/**
 * The update manifest on the configured Dingo server, or null when there is none and the packaged official feed is
 * the one to ask. Needs the server settings: they come with the first snapshot, so before that there is nothing to say.
 */
export function proxiedFeed(): string | null {
  const server = untracked(snapshot).serverUrl.trim().replace(/\/+$/, "");
  return server === "" ? null : `${server}/v1/updates/latest.json`;
}

/**
 * Asks for a newer, signed version from the one source there is: the configured server's copy of the official feed,
 * or, with no server, the official feed. A failure of either is the check's failure.
 */
async function checkSources(): Promise<AppUpdate | null> {
  // Without the settings "no server" cannot be told from "not loaded yet": do not guess towards the official feed.
  if (!untracked(ready)) throw new Error(t("update.notReady"));
  const locale = untracked(currentLanguage) === "zh" ? "zh-CN" : "en";
  const feed = proxiedFeed();
  return feed != null ? checkForUpdate({ locale, url: feed }) : checkForUpdate({ locale });
}

/** On Windows, drops what an earlier update left staged once the check finds nothing newer. Best effort. */
function tidyWindowsStaging(): void {
  if (platform.os === "windows") void windowsStep("cleanup").catch(() => {});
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

/**
 * Whether this is a signed Windows release that native installs: NSH's signed check found a `.zip` archive, or the
 * `Dingo-<version>-windows-x64-setup.exe` installer itself, on Windows. NSH says `canInstall: false` there because
 * Program Files is only writable by the system, so it must not decide.
 */
function isWindowsPackage(update: AppUpdate): boolean {
  return platform.os === "windows" && /(?:\.zip|\/Dingo-[^/?#]+-windows-x64-setup\.exe)(?:[?#].*)?$/i.test(update.url);
}

/** What the UI is offered: a Windows release native installs counts as installable (download, then restart). */
function offered(update: AppUpdate): AppUpdate {
  return isWindowsPackage(update) && !update.canInstall ? { ...update, canInstall: true } : update;
}

/** Runs one step of the Windows update in native; rejects with its words when it says it failed. */
async function windowsStep(action: "download" | "install" | "cleanup"): Promise<void> {
  const reply = await Dingo.windowsUpdate(action);
  let result: { ok?: boolean; error?: string } | null = null;
  try {
    result = JSON.parse(reply) as { ok?: boolean; error?: string } | null;
  } catch {
    // An answer that is not JSON is a failure all the same.
  }
  if (!result || result.ok !== true) throw new Error(typeof result?.error === "string" ? result.error : "");
}

function busyNow(): boolean {
  const kind = state().kind;
  return kind === "checking" || kind === "downloading" || kind === "installing";
}

/** Asks the configured source for a newer, signed version. */
export async function checkUpdate(): Promise<void> {
  if (busyNow()) return;
  fromNotice.set(false);
  if (!updatesConfigured()) {
    state.set({ kind: "unconfigured" });
    return;
  }
  state.set({ kind: "checking" });
  try {
    const update = await checkSources();
    if (!update) tidyWindowsStaging();
    state.set(update ? { kind: "available", update: offered(update) } : { kind: "latest", version: currentVersion() });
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
    if (isWindowsPackage(update)) {
      await windowsStep("download");
    } else {
      await downloadUpdate((progress) => {
        state.set({ kind: "downloading", update, received: progress.received, total: progress.total ?? null });
      });
    }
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
    if (isWindowsPackage(now.update)) {
      // The installer takes over; Dingo then leaves the way it always does (disconnecting first), and this run ends.
      await windowsStep("install");
      await quitApp();
    } else {
      await installAndRestart();
    }
  } catch (error) {
    state.set(failed("install", error));
  }
}

/** A final release: what the app downloads on its own. A pre-release waits for the user to ask in Settings. */
function isRelease(version: string): boolean {
  return !version.includes("-");
}

/**
 * Check, and download what can be installed here, with no one asking.
 *
 * - `quiet`: a failed check leaves the state as it was (the user never asked, so nothing is reported), and nothing runs
 *   without an update source. A failed download is kept as `error` so Settings can say it and offer a retry.
 * - not quiet (the restart prompt's retry): failures are reported as for a manual check.
 *
 * An update that cannot install itself, or a pre-release, stops at `available` for the user to decide.
 */
async function fetchUpdate(quiet: boolean): Promise<void> {
  if (busyNow()) return;
  if (!updatesConfigured()) {
    if (!quiet) state.set({ kind: "unconfigured" });
    return;
  }
  const before = state();
  fromNotice.set(!quiet);
  state.set({ kind: "checking" });
  let update: AppUpdate | null;
  try {
    update = await checkSources();
  } catch (error) {
    state.set(quiet ? before : failed("check", error));
    return;
  }
  if (!update) {
    tidyWindowsStaging();
    state.set({ kind: "latest", version: currentVersion() });
    return;
  }
  update = offered(update);
  state.set({ kind: "available", update });
  if (update.canInstall && isRelease(update.version)) await downloadFoundUpdate();
}

/** Asks again for the update the restart prompt could not install: the same quiet pipeline, but its failures are told. */
export function retryUpdate(): Promise<void> {
  return fetchUpdate(false);
}

/** Puts the restart prompt off until the next launch; Settings still offers the restart. */
export function postponeInstall(): void {
  const now = state();
  if (now.kind === "downloaded") postponed.set(now.update.version);
}

/** What the restart prompt shows (reactive): nothing, the update to install, its installation, or a failure. */
export type NoticeState =
  | { kind: "ready"; version: string }
  | { kind: "installing"; version: string }
  | { kind: "error"; text: string };

export function updateNotice(): NoticeState | null {
  const now = state();
  switch (now.kind) {
    case "downloaded":
      return postponed() === now.update.version ? null : { kind: "ready", version: now.update.version };
    case "installing":
      return { kind: "installing", version: now.update.version };
    case "error":
      return now.reason === "install" || fromNotice() ? { kind: "error", text: updateErrorText(now) } : null;
    default:
      return null;
  }
}

/**
 * Starts the quiet updates for the app's lifetime and returns what stops them.
 *
 * It does nothing in a build without an update source (a development run). A tick leaves alone whatever is under way
 * or waiting on the user (an update found, downloaded or installing, a restart that failed), so checks never overlap
 * and never take a step away from the user.
 */
export function startAutoUpdate(): () => void {
  if (!updatesConfigured()) return () => {};
  const tick = () => {
    const now = state();
    const idle =
      now.kind === "idle" ||
      now.kind === "latest" ||
      (now.kind === "error" && (now.reason === "check" || now.reason === "download"));
    if (idle) void fetchUpdate(true);
  };
  const first = setTimeout(tick, FIRST_CHECK_MS);
  const every = setInterval(tick, CHECK_EVERY_MS);
  return () => {
    clearTimeout(first);
    clearInterval(every);
  };
}
