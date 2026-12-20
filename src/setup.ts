// Choosing the one service the app talks to: a setup link (opened from the system or pasted) or an address
// and public key typed in. Nothing is saved, and nothing is sent to the new service, until the user confirms;
// native signs out and disconnects when the service actually changes.
//
// The link is exactly `dingo://setup?url=<encodeURIComponent>&key=<encodeURIComponent>`: no other fields.

import { computed, signal, untracked, UrlScheme } from "nsh";
import { resetServer, setServer, snapshot } from "./client";
import type { ServerSource } from "./client";
import { discoverServer } from "./discovery";
import { checkServer, checkUrl, parseLink, type Server, type SetupProblem } from "./setupLink";

export * from "./setupLink";

/**
 * `found`: the key was read from the address itself, so it proves nothing until the user compares it.
 * `changed`: the service already in use has this address but a different key.
 * `source`: how the key was obtained (typed, a setup link, or discovered and confirmed), kept with the local pin.
 */
export type Pending = ({ kind: "set"; found: boolean; changed: boolean; source: ServerSource } & Server) | { kind: "reset" };

const pending = signal<Pending | null>(null);
const looking = signal(false);
let lookup = 0;
const editing = signal(false);
const problem = signal<SetupProblem | null>(null);
/** The page was opened by a link, not by the user: cancelling goes back to where they were. */
let byLink = false;

/** The change waiting for the user's confirmation (reactive). */
export function setupPending(): Pending | null {
  return pending();
}

/** Whether a key is being looked up at the address typed in (reactive). */
export function setupLooking(): boolean {
  return looking();
}

/** Why the last input was refused (reactive). */
export function setupProblem(): SetupProblem | null {
  return problem();
}

/** Whether the setup page is open over the rest of the app (reactive). */
export const setupOpen = computed(() => editing() || pending() !== null);

export function openSetup(): void {
  byLink = false;
  problem.set(null);
  editing.set(true);
}

/** Leaves the setup page, dropping anything unconfirmed. */
export function closeSetup(): void {
  lookup++;
  looking.set(false);
  byLink = false;
  pending.set(null);
  problem.set(null);
  editing.set(false);
}

export function clearProblem(): void {
  problem.set(null);
}

/** Forgets a lookup still in flight (the user edited the address or changed mode). */
export function dropLookup(): void {
  lookup++;
  looking.set(false);
}

function same(server: Server): boolean {
  const s = untracked(snapshot);
  return s.configured && s.serverUrl === server.url && s.serverKey === server.key;
}

function changedKey(server: Server): boolean {
  const s = untracked(snapshot);
  return s.configured && s.serverUrl === server.url && s.serverKey !== server.key;
}

function propose(result: { server: Server } | { problem: SetupProblem }, found = false, source: ServerSource = "manual"): boolean {
  lookup++;
  looking.set(false);
  editing.set(true);
  if ("problem" in result) {
    problem.set(result.problem);
    return false;
  }
  if (same(result.server)) {
    pending.set(null);
    problem.set("setup.same");
    return false;
  }
  problem.set(null);
  pending.set({ kind: "set", found, changed: changedKey(result.server), source, ...result.server });
  return true;
}

/** A pasted or opened setup link: asks for confirmation when it is valid. */
export function offerLink(text: string): boolean {
  return propose(parseLink(text), false, "link");
}

/**
 * An address and key typed in: asks for confirmation when they are valid. The key may be left empty: native then
 * reads the one the address publishes (a plain GET, nothing of the user's), and that key is marked as unverified.
 * A key that was typed is always used as typed and never looked up.
 */
export async function offerFields(url: string, key: string): Promise<boolean> {
  if (key.trim() !== "") return propose(checkServer(url, key));
  const u = checkUrl(url);
  if ("problem" in u) return propose(u);
  const mine = ++lookup;
  problem.set(null);
  pending.set(null);
  editing.set(true);
  looking.set(true);
  let found: { url: string; key: string } | null = null;
  try {
    found = await discoverServer(u.url);
  } catch {
    found = null;
  }
  if (mine !== lookup) return false; // the page moved on (cancelled, link opened, typed again)
  // A reply about some other address (a redirect, a confused service) is not the answer to this one.
  const checked = found ? checkServer(found.url, found.key) : null;
  if (!checked || "problem" in checked || checked.server.url !== u.url) {
    looking.set(false);
    problem.set(found ? "setup.discoverMismatch" : "setup.discoverFailed");
    return false;
  }
  return propose(checked, true, "discovered");
}

/** Asks to go back to the build's own service. */
export function askReset(): void {
  lookup++;
  looking.set(false);
  problem.set(null);
  editing.set(true);
  pending.set({ kind: "reset" });
}

/** Drops the change waiting for confirmation; the page stays open when the user opened it. */
export function cancelPending(): void {
  lookup++;
  pending.set(null);
  if (byLink || !untracked(snapshot).configured) closeSetup();
}

/** Saves the waiting change. Closes the page when native took it; otherwise native's error stays on screen. */
export async function confirmPending(): Promise<void> {
  const next = untracked(pending);
  if (!next) return;
  if (next.kind === "set" && same(next)) {
    closeSetup();
    return;
  }
  const ok = next.kind === "set" ? await setServer(next.url, next.key, next.source) : await resetServer();
  if (ok && untracked(pending) === next) closeSetup();
}

/** Hears setup links the system hands the app (at launch or while it runs). `shown` brings the window forward. */
export function listenForLinks(shown: () => void): () => void {
  try {
    return UrlScheme.on("open", ({ url }) => {
      if (!/^dingo:/i.test(url)) return;
      if (!untracked(editing)) byLink = true;
      offerLink(url);
      shown();
    });
  } catch {
    return () => {};
  }
}
