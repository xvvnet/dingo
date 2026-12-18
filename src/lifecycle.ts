// The Windows client's life. It lives in the notification area: closing the window hides it there, and
// only an explicit quit (the tray's Quit, the app menu's, signing out of or shutting down Windows) ends it,
// after disconnecting. Two startup choices, both off until the user turns them on: starting with Windows
// (NSH's launch at login, the system's own facility) and restoring the connection Dingo had when it last
// exited. The Mac client keeps its own lifecycle and has neither.

import { effect, signal, Storage } from "nsh";
import { Application, type MenuItem } from "nsh/desktop";
import { IS_WINDOWS } from "./platform";
import { disconnectForQuit, ready, snapshot, toggle } from "./client";

/** Storage keys: the user's restore choice, and whether the tunnel was up when Dingo last ran. */
export const RESTORE_KEY = "dingo.restoreConnection";
export const WAS_CONNECTED_KEY = "dingo.wasConnected";

const restore = signal(false);
/** Set by a change made before the stored choice came back: the stored one must not undo it. */
let restoreTouched = false;
let quitting = false;

/** Whether Dingo reconnects at start when it was connected as it last exited (off unless chosen). */
export function restoreConnectionOn(): boolean {
  return restore();
}

/** Turns restoring the connection on or off, and keeps the choice. */
export function setRestoreConnection(next: boolean): void {
  restoreTouched = true;
  restore.set(next);
  Storage.setItem(RESTORE_KEY, next ? "1" : "0").catch(() => {});
}

/** Quits for good: disconnects first (given up after a few seconds), then exits. Repeated asks share the first. */
export async function quitApp(timeoutMs?: number): Promise<void> {
  if (quitting) return;
  quitting = true;
  try {
    await disconnectForQuit(timeoutMs);
  } catch (error) {
    console.warn("Dingo: disconnecting before quitting failed", error);
  } finally {
    Application.quit();
  }
}

/**
 * The app menu's Quit. The Mac's is the `quit` role with its own Cmd+Q. On Windows NSH gives that role Alt+F4, the
 * window's close key, so Alt+F4 would quit (and disconnect) instead of hiding the window to the tray. An item of our
 * own is not enough there: with no `quit` role in the menu NSH adds one, Alt+F4 included. So the role stays, with a
 * key of its own; it asks to quit as the system does, and the quit request listener quits through `quitApp`.
 */
export function quitMenuItem(windows = IS_WINDOWS): MenuItem {
  return windows ? { role: "quit", shortcut: "ctrl+q" } : { role: "quit" };
}

// ── Starting with Windows ─────────────────────────────────────────────────────

/** Whether the system starts Dingo at sign-in, as it says now; `null` until read. */
const atLogin = signal<boolean | null>(null);

export function launchAtLoginOn(): boolean | null {
  return atLogin();
}

/** Reads the system's setting again: the user may change it in Windows' own Startup apps. */
export async function readLaunchAtLogin(): Promise<void> {
  try {
    atLogin.set(await Application.launchAtLogin());
  } catch {
    atLogin.set(false);
  }
}

/** Turns starting at sign-in on or off when the user flips the switch (never at start). Resolves with the system's error, if any. */
export async function setLaunchAtLogin(next: boolean): Promise<string | null> {
  atLogin.set(next);
  try {
    await Application.setLaunchAtLogin(next);
    return null;
  } catch (error) {
    return error instanceof Error && error.message ? error.message : String(error);
  } finally {
    await readLaunchAtLogin();
  }
}

// ── Setup ──────────────────────────────────────────────────────────────────────

/**
 * Installs the Windows lifecycle and returns its cleanup: the app stays running with its window hidden, a
 * quit asks disconnect first (also for sign-out and shutdown), and the connection is restored once at start
 * when the user chose so and it was up as Dingo last exited.
 */
export function setupWindowsLifecycle(): () => void {
  let disposed = false;
  Application.setQuitMode("explicit");
  const offQuit = Application.on("quitRequest", () => quitApp());
  try {
    Application.setQuitRequestOptions({ system: true });
  } catch (error) {
    console.warn("Dingo: sign-out and shutdown will not disconnect first", error);
  }

  const saved = signal<{ restore: boolean; wasConnected: boolean } | null>(null);
  Promise.all([Storage.getItem(RESTORE_KEY), Storage.getItem(WAS_CONNECTED_KEY)]).then(
    ([choice, was]) => {
      if (!restoreTouched) restore.set(choice === "1");
      saved.set({ restore: choice === "1", wasConnected: was === "1" });
    },
    () => saved.set({ restore: false, wasConnected: false }),
  );

  let decided = false;
  let written: string | null = null;
  effect(() => {
    if (disposed || !ready()) return;
    const s = snapshot();
    const start = saved();
    if (!start) return;
    if (!decided) {
      decided = true;
      written = start.wasConnected ? "1" : "0";
      if (start.restore && start.wasConnected && s.configured && s.account && s.state === "disconnected" && !s.error) {
        // Out of the effect: connecting writes the client's state.
        setTimeout(() => void toggle(), 0);
        return;
      }
    }
    // What the next start restores: up or down as it settles; the disconnect of a quit is not the user's choice.
    if (quitting) return;
    const next = s.state === "connected" ? "1" : s.state === "disconnected" || s.state === "error" ? "0" : null;
    if (next === null || next === written) return;
    written = next;
    Storage.setItem(WAS_CONNECTED_KEY, next).catch(() => {});
  });

  void readLaunchAtLogin();

  return () => {
    disposed = true;
    offQuit();
  };
}
