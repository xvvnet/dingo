// Which service the phone talks to, and the user's trust in it.
//
// A service is an address and its Ed25519 key. A key typed in or carried by a setup link (opened, pasted or
// scanned) is pinned: used as given, never looked up. With no key, native reads the one the address publishes
// (`discoverServer`), which proves nothing until the user compares its fingerprint. Nothing of the user's is
// sent anywhere until they confirm: the login page asks before the email and password leave the device. A
// different key for the address in use is never taken quietly: it gets its own warning and an explicit choice.

import { untracked } from "nsh";
import { AlertDialog } from "nsh/base";
import { t } from "nsh/i18n";
import type { TranslationKey } from "nsh/i18n";
import { setServer, snapshot } from "../client";
import type { ServerSource } from "../client";
import { discoverServer } from "../discovery";
import { checkKey, checkUrl, displayUrl, parseLink } from "../setupLink";

export interface Candidate {
  url: string;
  key: string;
  /** The key came from the address itself (`discoverServer`), not from the user or a link. */
  found: boolean;
  /** How the key was obtained, kept with the local pin. Left out: `discovered` when `found`, else `manual`. */
  source?: ServerSource;
}

/** A refusal, written in the language shown when it is read. */
export type Problem = () => string;

export type Verdict = "same" | "new" | "changed";

/** A setup link's text: the whole of it, as it was pasted, opened or scanned. */
export function isLink(text: string): boolean {
  return /^\s*dingo:/i.test(text);
}

/** An address as typed on a phone: `https://` is assumed when no scheme is given. */
export function normalizeAddress(input: string): string {
  const text = input.trim();
  if (text === "" || /^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return text;
  return `https://${text}`;
}

/** The address as the fields show it: without `https://`. */
export function addressText(url: string): string {
  return displayUrl(url);
}

function problemOf(key: string): Problem {
  return () => t(key as TranslationKey);
}

/**
 * The service of the last setup link read. A link fills the login fields, and what those hold is resolved again
 * on submit: the same address and key, unedited, are still the link's (`source: "link"`); anything edited is typed.
 */
let linked: { url: string; key: string } | null = null;

/** Reads a setup link into a pinned service, or why it was refused. */
export function readLink(text: string): { server: Candidate } | { problem: Problem } {
  const r = parseLink(text);
  if ("problem" in r) return { problem: problemOf(r.problem) };
  linked = { url: r.server.url, key: r.server.key };
  return { server: { url: r.server.url, key: r.server.key, found: false, source: "link" } };
}

/**
 * The service the fields name. `address` may be a whole setup link. A typed key is pinned; with none, the
 * configured key of the same address stands (it was trusted before), else native reads the address's key.
 */
export async function resolveService(address: string, keyInput: string): Promise<{ server: Candidate } | { problem: Problem }> {
  if (address.trim() === "") return { problem: problemOf("mobile.err.server") };
  if (isLink(address)) return readLink(address);
  const u = checkUrl(normalizeAddress(address));
  if ("problem" in u) return { problem: problemOf(u.problem) };
  if (keyInput.trim() !== "") {
    const key = checkKey(keyInput);
    if (key === null) return { problem: problemOf("setup.badKey") };
    const source: ServerSource = linked !== null && linked.url === u.url && linked.key === key ? "link" : "manual";
    return { server: { url: u.url, key, found: false, source } };
  }
  const s = untracked(snapshot);
  if (s.configured && s.serverUrl === u.url && checkKey(s.serverKey) !== null) return { server: { url: u.url, key: s.serverKey, found: false, source: "manual" } };
  let found: { url: string; key: string };
  try {
    found = await discoverServer(u.url);
  } catch (error) {
    const message = error instanceof Error ? error.message.trim() : "";
    return { problem: () => (message ? t("mobile.err.discover", { message }) : t("mobile.err.discoverNoDetail")) };
  }
  // The reply must name the address asked about, and carry a well-formed key: anything else is ignored.
  const back = checkUrl(found.url);
  const key = checkKey(found.key);
  if ("problem" in back || back.url !== u.url || key === null) return { problem: problemOf("mobile.err.mismatch") };
  return { server: { url: u.url, key, found: true, source: "discovered" } };
}

/** How `c` stands against the service in use: the same one, another one, or the same address with another key. */
export function verdict(c: Candidate): Verdict {
  const s = untracked(snapshot);
  if (!s.configured || s.serverUrl === "") return "new";
  if (s.serverUrl === c.url) return s.serverKey === c.key ? "same" : "changed";
  return "new";
}

/** Trust dialogs show the full SHA-256 digest, grouped like the short fingerprint in Settings. */
function fullFingerprint(key: string): string | null {
  const checked = checkKey(key);
  if (!checked) return null;
  try {
    const bytes = Uint8Array.from(atob(checked), (character) => character.charCodeAt(0));
    const hex = crypto.createHash("sha256").update(bytes).digest("hex").toUpperCase();
    return hex.match(/.{4}/g)?.join(" ") ?? null;
  } catch {
    return null;
  }
}

/**
 * Asks the user to trust `c`, with its fingerprint. The same service needs no question. A changed key gets
 * its own warning, the new key's button marked destructive. `switching`: the user is signed in, and saving it
 * signs out. True when the user chose to go on.
 */
export async function confirmTrust(c: Candidate, switching = false): Promise<boolean> {
  const v = verdict(c);
  if (v === "same") return true;
  const server = addressText(c.url);
  const fp = fullFingerprint(c.key);
  if (!fp) return false;
  const note = switching ? `\n\n${t("mobile.trust.switchNote")}` : "";
  const options =
    v === "changed"
      ? {
          title: t("mobile.trust.changedTitle"),
          description: t("mobile.trust.changedBody", { server, old: fullFingerprint(untracked(snapshot).serverKey) ?? "—", fingerprint: fp }) + note,
          actions: [
            { id: "cancel", label: t("mobile.trust.cancel"), role: "cancel" as const },
            { id: "trust", label: t("mobile.trust.changedConfirm"), role: "destructive" as const },
          ],
        }
      : {
          title: t("mobile.trust.title"),
          description: t(c.found ? "mobile.trust.bodyFound" : "mobile.trust.body", { server, fingerprint: fp }) + note,
          actions: [
            { id: "cancel", label: t("mobile.trust.cancel"), role: "cancel" as const },
            { id: "trust", label: t("mobile.trust.confirm"), role: "default" as const },
          ],
        };
  try {
    const result = await AlertDialog.show(options);
    return result.action === "trust";
  } catch {
    // No dialog could be shown: nothing is trusted.
    return false;
  }
}

/** Saves `c` as the service, once trusted. The same service is not sent again. True when it is in use. */
export async function useService(c: Candidate): Promise<boolean> {
  if (verdict(c) === "same") return true;
  const ok = await setServer(c.url, c.key, c.source ?? (c.found ? "discovered" : "manual"));
  if (ok) linked = null;
  return ok;
}
