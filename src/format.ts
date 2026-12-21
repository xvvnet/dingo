// Display helpers shared by the UI, tray and tests. Text comes from `locales/tray.yml` (`fmt.*`) through
// `nsh/i18n`'s `t`; the rest is pure. Each text function takes an optional last `locale` (`"zh-CN"`, `"en"`)
// for a language other than the one shown (tests and screen-reader text built ahead); left out, it follows
// the language shown, so a view or an effect that calls it updates when the language changes.

import { t } from "nsh/i18n";
import type { TranslationKey } from "nsh/i18n";
import type { RateUnit } from "./telemetry";

export type TunnelState = "disconnected" | "connecting" | "connected" | "disconnecting" | "error";

/** Arguments of a translation: what fills its `%{name}` patterns. */
export type TextArgs = Record<string, string | number>;

/** `t` with the language as a trailing optional argument: `locale` asks for another than the one shown. */
export function tr(key: TranslationKey, args?: TextArgs, locale?: string): string {
  const options = locale ? { ...args, locale } : args;
  return (t as unknown as (key: string, options?: Record<string, unknown>) => string)(key, options);
}

/** A text by count: `<key>.one` for 1, `<key>.other` otherwise (some languages write both alike). */
export function trCount(key: string, n: number, args: TextArgs = {}, locale?: string): string {
  return tr(`${key}.${n === 1 ? "one" : "other"}` as TranslationKey, { ...args, n }, locale);
}

/** A comma-separated list the translations hold (`fmt.weekdays.compact`). */
function list(key: TranslationKey, locale?: string): string[] {
  return tr(key, undefined, locale).split(",");
}

const UNITS = ["B", "KB", "MB", "GB", "TB"] as const;

/** 1024-based, e.g. `0 B`, `1.50 KB`, `12.3 MB`, `256 GB`. Invalid input reads as 0. */
export function formatBytes(bytes: number): string {
  let value = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  if (unit === 0) return `${Math.floor(value)} B`;
  const digits = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${UNITS[unit]}`;
}

/** Elapsed time as `mm:ss`, `h:mm:ss`, or `n天 hh:mm:ss` (`nd hh:mm:ss`). Negative or invalid reads as 00:00. */
export function formatDuration(ms: number, locale?: string): string {
  const total = Number.isFinite(ms) && ms > 0 ? Math.floor(ms / 1000) : 0;
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const two = (n: number) => String(n).padStart(2, "0");
  if (days > 0) return tr("fmt.duration.days", { days, time: `${two(hours)}:${two(minutes)}:${two(seconds)}` }, locale);
  if (hours > 0) return `${hours}:${two(minutes)}:${two(seconds)}`;
  return `${two(minutes)}:${two(seconds)}`;
}

/** Alias of `formatDuration`. */
export const formatElapsed = formatDuration;

/** The user-facing name of a tunnel state. */
export function stateText(state: TunnelState, locale?: string): string {
  return tr(`fmt.state.${state}`, undefined, locale);
}

/** Live values keep their chosen unit throughout the transition. */
export function rateParts(bytesPerSecond: number, unit?: RateUnit): { n: string; u: RateUnit } {
  const r = Number.isFinite(bytesPerSecond) && bytesPerSecond > 0 ? bytesPerSecond : 0;
  const u = unit ?? (r >= 1073741824 ? "GB/s" : r >= 1048576 ? "MB/s" : r >= 1024 ? "KB/s" : "B/s");
  if (u === "B/s") return { n: String(Math.round(r)), u };
  if (u === "KB/s") {
    const k = r / 1024;
    return { n: k.toFixed(k >= 100 ? 0 : 1), u };
  }
  const value = r / (u === "MB/s" ? 1048576 : 1073741824);
  return { n: value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2), u };
}

export function formatRate(bytesPerSecond: number, unit?: RateUnit): string {
  const { n, u } = rateParts(bytesPerSecond, unit);
  return `${n} ${u}`;
}

/** A rate in at most four characters for the menu bar: `0B`, `512B`, `12K`, `999K`, `1.2M`, `340M`, `1.0G`. */
export function shortRate(bytesPerSecond: number, unit?: RateUnit): string {
  const r = Number.isFinite(bytesPerSecond) && bytesPerSecond > 0 ? bytesPerSecond : 0;
  if (r < 1000 && (!unit || unit === "B/s")) return `${Math.round(r)}B`;
  const k = r / 1024;
  if (k < 999.5 && unit !== "MB/s" && unit !== "GB/s") return `${Math.round(k)}K`;
  const m = r / 1048576;
  if (m < 999.5 && unit !== "GB/s") return m < 9.95 ? `${m.toFixed(1)}M` : `${Math.round(m)}M`;
  const g = r / 1073741824;
  return g < 9.95 ? `${g.toFixed(1)}G` : `${Math.round(g)}G`;
}

/**
 * Monday-first weekday names in Chinese (`一` … `日`). Kept for what imports it; views use `weekdays()`,
 * which follows the language shown.
 */
export const WEEKDAYS = ["一", "二", "三", "四", "五", "六", "日"] as const;

/** Monday-first compact weekday names for the heat maps (`一` … `日`, `Mo` … `Su`). */
export function weekdays(locale?: string): string[] {
  return list("fmt.weekdays.compact", locale);
}

/** One compact weekday name, `day` 0 for Monday. */
export function weekdayCompact(day: number, locale?: string): string {
  return weekdays(locale)[day] ?? "";
}

/** A weekday name for a sentence (`周一`, `Mon`), `day` 0 for Monday. */
export function weekdayShort(day: number, locale?: string): string {
  return list("fmt.weekdays.short", locale)[day] ?? "";
}

/** A month's full name (`3 月`, `March`), `month` 1 to 12. */
export function monthName(month: number, locale?: string): string {
  return list("fmt.months.long", locale)[month - 1] ?? String(month);
}

/** A month's short name (`3 月`, `Mar`), `month` 1 to 12. */
export function monthShort(month: number, locale?: string): string {
  return list("fmt.months.short", locale)[month - 1] ?? String(month);
}

/** A date without its year (`3 月 18 日`, `Mar 18`). */
export function monthDay(month: number, day: number, locale?: string): string {
  return tr("fmt.monthDay", { month: monthShort(month, locale), day }, locale);
}

/** Shortens `text` to at most `max` characters, ending in an ellipsis when cut. */
export function truncate(text: string, max: number): string {
  const chars = Array.from(text.replace(/\s+/g, " ").trim());
  return chars.length <= max ? chars.join("") : `${chars.slice(0, Math.max(0, max - 1)).join("")}…`;
}
