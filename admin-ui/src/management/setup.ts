import { create } from "qrcode";
import type { MessageKey } from "./messages";

/** The shared public address and Ed25519 public key. The address is only used to build the setup link; it is never saved. */

export function isLoopbackHost(host: string): boolean {
  const h = String(host || "").toLowerCase();
  return h === "localhost" || h.endsWith(".localhost") || h === "[::1]" || /^127(\.\d{1,3}){3}$/.test(h);
}

export type UrlCheck = { url: string } | { error: MessageKey };

export function checkServiceUrl(raw: string): UrlCheck {
  const s = String(raw || "").trim();
  if (!s) return { error: "sv.urlEmpty" };
  if (s.length > 2048) return { error: "sv.urlLong" };
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) return { error: "sv.urlBad" };
  let u: URL;
  try { u = new URL(s); } catch { return { error: "sv.urlBad" }; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return { error: "sv.urlScheme" };
  if (!u.hostname) return { error: "sv.urlBad" };
  if (u.username || u.password) return { error: "sv.urlCred" };
  if (u.search || u.hash || s.includes("?") || s.includes("#")) return { error: "sv.urlExtra" };
  if (u.protocol === "http:" && !isLoopbackHost(u.hostname)) return { error: "sv.urlHttps" };
  return { url: u.origin + u.pathname.replace(/\/+$/, "") };
}

/** A 32-byte Ed25519 public key in standard base64 (44 characters, one `=`). */
export function validKey(k: unknown): k is string {
  if (typeof k !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(k)) return false;
  try { return atob(k).length === 32; } catch { return false; }
}

export function setupLink(url: string, key: string): string {
  return `dingo://setup?url=${encodeURIComponent(url)}&key=${encodeURIComponent(key)}`;
}

/* ── QR code: generated locally with the `qrcode` package, never through a request ── */

export interface QrCode {
  size: number;
  version: number;
  dark(x: number, y: number): boolean;
}

/** Error-correction level M. Throws when the text does not fit the largest (version 40) code. */
export function encodeQr(text: string): QrCode {
  const code = create(text, { errorCorrectionLevel: "M" });
  const { modules } = code;
  return { size: modules.size, version: code.version, dark: (x, y) => modules.get(y, x) === 1 };
}

export const QUIET_ZONE = 4;

/** One path of square modules (`M x y h w v1 h-w z` runs), inside a quiet zone of 4 modules. */
export function qrPath(code: QrCode): string {
  let d = "";
  for (let y = 0; y < code.size; y++) {
    let from = -1;
    for (let x = 0; x <= code.size; x++) {
      if (x < code.size && code.dark(x, y)) {
        if (from < 0) from = x;
      } else if (from >= 0) {
        d += `M${from + QUIET_ZONE} ${y + QUIET_ZONE}h${x - from}v1h${from - x}z`;
        from = -1;
      }
    }
  }
  return d;
}

export type QrView = { kind: "none" } | { kind: "toolong" } | { kind: "ok"; dim: number; path: string; version: number };

export function buildQr(link: string): QrView {
  if (!link) return { kind: "none" };
  let code: QrCode;
  try { code = encodeQr(link); } catch { return { kind: "toolong" }; }
  return { kind: "ok", dim: code.size + QUIET_ZONE * 2, path: qrPath(code), version: code.version };
}
