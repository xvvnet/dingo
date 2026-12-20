/** Dependency-free formatting shared by the traffic and management pages. */

export type Lang = "zh" | "en";

export const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;

export function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

export function hm(d: Date): string {
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

/** "12.3 MB" as [value, unit], so a caller can style the unit separately. */
export function bytesParts(raw: number): [string, string] {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  const n = Number(raw);
  let b = Math.max(0, Number.isFinite(n) ? n : 0);
  let i = 0;
  while (b >= 1024 && i < units.length - 1) {
    b /= 1024;
    i += 1;
  }
  return [i === 0 ? String(Math.round(b)) : b.toFixed(b >= 100 ? 0 : b >= 10 ? 1 : 2), units[i]!];
}

/** "Jan 5, 2026" / "2026年1月5日". */
export function dayText(ms: number, lang: Lang): string {
  const d = new Date(ms);
  return lang === "en"
    ? `${MONTHS[d.getMonth()]} ${d.getDate()}, ${d.getFullYear()}`
    : `${d.getFullYear()}年${d.getMonth() + 1}月${d.getDate()}日`;
}

/** Date and time; the year only appears when it differs from `nowMs`'s. */
export function dateLong(ms: number, lang: Lang, withSec = false, nowMs = Date.now()): string {
  const d = new Date(ms);
  const otherYear = d.getFullYear() !== new Date(nowMs).getFullYear();
  const base =
    lang === "en"
      ? `${MONTHS[d.getMonth()]} ${d.getDate()}${otherYear ? `, ${d.getFullYear()}` : ""}, ${hm(d)}`
      : `${otherYear ? `${d.getFullYear()}年` : ""}${d.getMonth() + 1}月${d.getDate()}日 ${hm(d)}`;
  return withSec ? `${base}:${pad2(d.getSeconds())}` : base;
}

export function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(params)) {
    if (v !== "" && v != null) parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
  }
  return parts.length ? `?${parts.join("&")}` : "";
}

export function shortId(id: unknown): string {
  const s = String(id ?? "");
  return s.length > 12 ? s.slice(0, 8) : s;
}
