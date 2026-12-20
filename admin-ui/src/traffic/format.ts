import type { Language } from "../shared";
import { MONTHS as MON, bytesParts, dateLong, dayText, hm, pad2, qs, shortId } from "../format";
import { t } from "./i18n";

export { bytesParts, dateLong, hm, pad2, qs, shortId };

export const MIN = 60_000;
export const HOUR = 3_600_000;
export const DAY = 86_400_000;

const NF_CACHE: Record<Language, Intl.NumberFormat> = {
  zh: new Intl.NumberFormat("zh-CN"),
  en: new Intl.NumberFormat("en-US"),
};

export function formatNum(n: number | null | undefined, lang: Language): string {
  return NF_CACHE[lang].format(n || 0);
}

export function formatBytes(b: number): string {
  const [val, unit] = bytesParts(b);
  return `${val} ${unit}`;
}

export function formatRate(b: number): string {
  return `${formatBytes(b)}/s`;
}

export function hms(d: Date): string {
  return `${hm(d)}:${pad2(d.getSeconds())}`;
}

export function md(d: Date, lang: Language): string {
  return lang === "en" ? `${MON[d.getMonth()]} ${d.getDate()}` : `${d.getMonth() + 1}/${d.getDate()}`;
}

export function sameDay(a: Date, b: Date): boolean {
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}

export function when(ms: number, lang: Language, nowMs = Date.now()): string {
  if (!ms) return "—";
  const d = new Date(ms);
  const now = new Date(nowMs);
  const otherYear = d.getFullYear() !== now.getFullYear();
  const time = hms(d);
  if (sameDay(d, now)) return time;
  return lang === "en"
    ? `${md(d, lang)}${otherYear ? `, ${d.getFullYear()}` : ""} ${time}`
    : `${otherYear ? `${d.getFullYear()}/` : ""}${md(d, lang)} ${time}`;
}

export const day = dayText;

export function ago(ms: number | null | undefined, lang: Language, nowMs = Date.now()): string {
  if (!ms) return t(lang, "never");
  const s = (nowMs - ms) / 1000;
  if (s < 60) return t(lang, "ago.now");
  if (s < 3600) return t(lang, "ago.min", { n: Math.floor(s / 60) });
  if (s < 86400) return t(lang, "ago.hr", { n: Math.floor(s / 3600) });
  if (s < 30 * 86400) {
    const n = Math.floor(s / 86400);
    return t(lang, n === 1 ? "ago.day1" : "ago.days", { n });
  }
  return day(ms, lang);
}

export function dur(ms: number, lang: Language): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (ms < 1000) return t(lang, "dur.lt1");
  if (s < 60) return t(lang, "dur.s", { s });
  if (s < 3600) return t(lang, "dur.ms", { m: Math.floor(s / 60), s: s % 60 });
  return t(lang, "dur.hm", { h: Math.floor(s / 3600), m: Math.floor((s % 3600) / 60) });
}

export function spanLabel(from: number, to: number, lang: Language): string {
  const a = new Date(from);
  const b = new Date(to - 1);
  if (sameDay(a, b)) return `${md(a, lang)} ${hm(a)}–${hm(new Date(to))}`;
  return `${md(a, lang)} ${hm(a)} – ${md(b, lang)} ${hm(new Date(to))}`;
}

export function bucketName(ms: number, lang: Language): string {
  if (ms < MIN) return t(lang, "bk.s", { n: Math.round(ms / 1000) });
  if (ms < HOUR) return t(lang, "bk.m", { n: Math.round(ms / MIN) });
  if (ms < DAY) return t(lang, "bk.h", { n: Math.round(ms / HOUR) });
  return t(lang, "bk.d", { n: Math.round(ms / DAY) });
}

export function distinct(list: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of list) {
    if (v && !seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out.sort((a, b) => a.localeCompare(b));
}

export function latencyText(ms: number | null | undefined, lang: Language): string {
  return ms == null ? "—" : t(lang, "ms", { n: formatNum(Math.round(ms), lang) });
}

export function networkText(n: string): string {
  return n === "tcp" || n === "udp" ? n.toUpperCase() : "";
}

export function textOrDash(v: string | null | undefined): string {
  return v ? String(v) : "—";
}

export function revText(revision: number, target: number, lang: Language): string {
  return target && target !== revision
    ? `${formatNum(revision, lang)} → ${formatNum(target, lang)}`
    : formatNum(revision, lang);
}

export function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  return (err as { name?: unknown }).name === "AbortError";
}

export function errMessage(err: unknown, lang: Language): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === "string" && err) return err;
  return t(lang, "err.unknown");
}
