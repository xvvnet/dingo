// What the native side can tell the app about a service, shared by the desktop setup page and the mobile app.
// Every call is one `Dingo.request` with the reply `{ ok: true, ... }` or `{ ok: false, error }`; nothing here
// reads or sends an account, and a rejected call throws an Error whose message is native's own words.

import { Dingo } from "dingo-native";

async function call(request: Record<string, unknown>): Promise<Record<string, unknown>> {
  const raw = await Dingo.request(JSON.stringify(request));
  let reply: unknown;
  try {
    reply = JSON.parse(raw);
  } catch {
    throw new Error("");
  }
  if (typeof reply !== "object" || reply === null || Array.isArray(reply)) throw new Error("");
  const r = reply as Record<string, unknown>;
  if (r.ok !== true) throw new Error(typeof r.error === "string" ? r.error : "");
  return r;
}

function text(value: unknown): string {
  if (typeof value !== "string") throw new Error("");
  return value;
}

/**
 * Asks native to read the public key a service publishes at `GET <url>/v1/service` (no account, no cookies).
 * The key is only what the address claims: show it for confirmation, never trust it silently.
 */
export async function discoverServer(url: string): Promise<{ url: string; key: string }> {
  const r = await call({ action: "discoverServer", url });
  return { url: text(r.url), key: text(r.key) };
}

/** Opens the camera until it reads a Dingo setup link (iOS), and returns the link text. Rejects when cancelled. */
export async function scanSetupLink(): Promise<string> {
  const r = await call({ action: "scanSetupLink" });
  return text(r.link);
}

/** The product's version (`nsh.json`) and the platform's build number. */
export async function productInfo(): Promise<{ version: string; build: string }> {
  const r = await call({ action: "productInfo" });
  return { version: text(r.version), build: text(r.build) };
}
