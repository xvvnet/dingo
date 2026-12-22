export interface Server {
  url: string;
  key: string;
}

/** Why an input was refused, as an `app.yml` key (shown in the language of the moment). */
export type SetupProblem =
  | "setup.badLink"
  | "setup.badUrl"
  | "setup.insecureUrl"
  | "setup.badKey"
  | "setup.same"
  | "setup.discoverFailed"
  | "setup.discoverMismatch";

const MAX_URL = 2048;
// Windows' Shell may hand the link over as `dingo://setup/?...`; both forms are the same link.
const LINK_PREFIXES = ["dingo://setup?", "dingo://setup/?"];

function loopback(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
}

/** A service address: HTTPS, or plain HTTP to this device only; no credentials, query or fragment. Trailing slash dropped. */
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

/** Reads a whole setup link, rejecting extra or repeated fields. */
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

/** The whole SHA-256 of the key's bytes in groups of four, or null when it cannot be computed. Shown where trust is decided. */
export function fullFingerprint(key: string): string | null {
  const checked = checkKey(key);
  if (checked === null) return null;
  try {
    const bytes = Uint8Array.from(atob(checked), (character) => character.charCodeAt(0));
    const hex = crypto.createHash("sha256").update(bytes).digest("hex").toUpperCase();
    return hex.match(/.{4}/g)?.join(" ") ?? null;
  } catch {
    return null;
  }
}

/** The first four groups of `fullFingerprint` (`1A2B 3C4D 5E6F 7A8B`), for settings and previews. */
export function fingerprint(key: string): string | null {
  return fullFingerprint(key)?.slice(0, 19) ?? null;
}

/** The address as shown: without `https://`. */
export function displayUrl(url: string): string {
  return url.replace(/^https:\/\//i, "");
}
