// What the native side can tell the app about a service, shared by the desktop setup page and the mobile app.
// Every call is one typed `Dingo.request`; nothing here reads or sends an account, and a rejected
// call throws an Error whose message is native's own words.

import { Dingo, type Request as NativeRequest, type Response as NativeResponse } from "dingo-native";

type UtilityRequest = Extract<NativeRequest, { action: "discoverServer" | "productInfo" }>;

async function call(request: UtilityRequest): Promise<NativeResponse> {
  const reply = await Dingo.request(request);
  if (reply.kind === "error") throw new Error(reply.error);
  return reply;
}

/**
 * Asks native to read the public key a service publishes at `GET <url>/v1/service` (no account, no cookies).
 * The key is only what the address claims: show it for confirmation, never trust it silently.
 */
export async function discoverServer(url: string): Promise<{ url: string; key: string }> {
  const r = await call({ action: "discoverServer", url });
  if (r.kind !== "discovery") throw new Error("");
  return r;
}

/** The product's version (`nsh.json`) and the platform's build number. */
export async function productInfo(): Promise<{ version: string; build: string }> {
  const r = await call({ action: "productInfo" });
  if (r.kind !== "productInfo") throw new Error("");
  return r;
}
