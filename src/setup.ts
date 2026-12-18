// Choosing the one service the app talks to: a setup link (opened from the system or pasted) or an address
// and public key typed in. Nothing is saved, and nothing is sent to the new service, until the user confirms;
// native signs out and disconnects when the service actually changes.
//
// The link is exactly `dingo://setup?url=<encodeURIComponent>&key=<encodeURIComponent>`: no other fields.

import { computed, signal, untracked, UrlScheme } from "nsh";
import { resetServer, setServer, snapshot } from "./client";

export interface Server {
  url: string;
  key: string;
}

/** Why an input was refused, as an `app.yml` key (shown in the language of the moment). */
export type SetupProblem = "setup.badLink" | "setup.badUrl" | "setup.insecureUrl" | "setup.badKey" | "setup.same";

export type Pending = ({ kind: "set" } & Server) | { kind: "reset" };

const MAX_URL = 2048;
// Windows' Shell may hand the link over as `dingo://setup/?...`; both forms are the same link.
const LINK_PREFIXES = ["dingo://setup?", "dingo://setup/?"];

function loopback(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
}

/** A service address: HTTPS, or plain HTTP to this Mac only; no credentials, query or fragment. Trailing slash dropped. */
export function checkUrl(input: string): { url: string } | { problem: SetupProblem } {
  const text = input.trim();
  if (text === "" || text.length > MAX_URL || /\s/.test(text)) return { problem: "setup.badUrl" };
  const u = URL.parse(text);
  if (!u || !u.hostname || u.username !== "" || u.password !== "" || u.search !== "" || u.hash !== "" || text.includes("?") || text.includes("#")) {
    return { problem: "setup.badUrl" };
  }
  if (u.protocol === "http:") {
    if (!loopback(u.hostname)) return { problem: "setup.insecureUrl" };
  } else if (u.protocol !== "https:") {
    return { problem: "setup.badUrl" };
  }
  const path = u.pathname.replace(/\/+$/, "");
  return { url: `${u.protocol}//${u.host}${path}` };
}

/** An Ed25519 public key: 32 bytes in standard, padded, canonical base64 (44 characters). */
export function checkKey(input: string): string | null {
  const key = input.trim();
  return /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(key) ? key : null;
}

/** Reads a whole setup link, or null when it is anything else (extra or repeated fields included). */
export function parseLink(input: string): { server: Server } | { problem: SetupProblem } {
  const text = input.trim();
  const prefix = LINK_PREFIXES.find((p) => text.slice(0, p.length).toLowerCase() === p);
  if (prefix === undefined || text.length > MAX_URL * 2) return { problem: "setup.badLink" };
  const fields = new Map<string, string>();
  for (const part of text.slice(prefix.length).split("&")) {
    const at = part.indexOf("=");
    if (at <= 0) return { problem: "setup.badLink" };
    const name = part.slice(0, at);
    if ((name !== "url" && name !== "key") || fields.has(name)) return { problem: "setup.badLink" };
    try {
      fields.set(name, decodeURIComponent(part.slice(at + 1)));
    } catch {
      return { problem: "setup.badLink" };
    }
  }
  const url = fields.get("url");
  const key = fields.get("key");
  if (url === undefined || key === undefined) return { problem: "setup.badLink" };
  return checkServer(url, key);
}

/** Checks an address and key typed in separately. */
export function checkServer(url: string, key: string): { server: Server } | { problem: SetupProblem } {
  const u = checkUrl(url);
  if ("problem" in u) return u;
  const k = checkKey(key);
  if (k === null) return { problem: "setup.badKey" };
  return { server: { url: u.url, key: k } };
}

/** A short SHA-256 fingerprint of the key's bytes (`1A2B 3C4D 5E6F 7A8B`), or null when it cannot be computed. */
export function fingerprint(key: string): string | null {
  if (checkKey(key) === null) return null;
  try {
    const raw = atob(key);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    const hex = crypto.createHash("sha256").update(bytes).digest("hex").slice(0, 16).toUpperCase();
    return hex.match(/.{4}/g)?.join(" ") ?? null;
  } catch {
    return null;
  }
}

/** The address as shown: without `https://`. */
export function displayUrl(url: string): string {
  return url.replace(/^https:\/\//i, "");
}

const pending = signal<Pending | null>(null);
const editing = signal(false);
const problem = signal<SetupProblem | null>(null);
/** The page was opened by a link, not by the user: cancelling goes back to where they were. */
let byLink = false;

/** The change waiting for the user's confirmation (reactive). */
export function setupPending(): Pending | null {
  return pending();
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
  byLink = false;
  pending.set(null);
  problem.set(null);
  editing.set(false);
}

export function clearProblem(): void {
  problem.set(null);
}

function same(server: Server): boolean {
  const s = untracked(snapshot);
  return s.configured && s.serverUrl === server.url && s.serverKey === server.key;
}

function propose(result: { server: Server } | { problem: SetupProblem }): boolean {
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
  pending.set({ kind: "set", ...result.server });
  return true;
}

/** A pasted or opened setup link: asks for confirmation when it is valid. */
export function offerLink(text: string): boolean {
  return propose(parseLink(text));
}

/** An address and key typed in: asks for confirmation when they are valid. */
export function offerFields(url: string, key: string): boolean {
  return propose(checkServer(url, key));
}

/** Asks to go back to the build's own service. */
export function askReset(): void {
  problem.set(null);
  editing.set(true);
  pending.set({ kind: "reset" });
}

/** Drops the change waiting for confirmation; the page stays open when the user opened it. */
export function cancelPending(): void {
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
  const ok = next.kind === "set" ? await setServer(next.url, next.key) : await resetServer();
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
