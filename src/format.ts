// Display helpers shared by the UI, tray and tests. Text comes from `locales/tray.yml` (`fmt.*`) through
// `nsh/i18n`'s `t`; the rest is pure. Each text function takes an optional last `locale` (`"zh-CN"`, `"en"`)
// for a language other than the one shown (tests and screen-reader text built ahead); left out, it follows
// the language shown, so a view or an effect that calls it updates when the language changes.

import { t } from "nsh/i18n";
import type { LocaleTag, TranslationKey, Translations } from "nsh/i18n";
import type { RateUnit } from "./telemetry";

export type TunnelState = "disconnected" | "connecting" | "connected" | "disconnecting" | "error";

/** Arguments of a translation: what fills its `%{name}` patterns. */
export type TextArgs = Record<string, string | number>;

/** What a key's `%{name}` patterns take: nsh's declaration of it (from `locales/`), checked at every call. */
type KeyArgs<K extends TranslationKey> = K extends keyof Translations ? Translations[K] : TextArgs;

/** `tr`'s trailing arguments: `args` where the text has patterns (left out where it has none), then `locale`. */
type TrRest<K extends TranslationKey> = keyof KeyArgs<K> extends never
  ? [args?: undefined, locale?: LocaleTag]
  : [args: KeyArgs<K>, locale?: LocaleTag];

/** `t` with the language as a trailing optional argument: `locale` asks for another than the one shown. */
export function tr<K extends TranslationKey>(key: K, ...rest: TrRest<K>): string {
  const [args, locale] = rest as [Record<string, unknown> | undefined, LocaleTag | undefined];
  const options = locale ? { ...args, locale } : args;
  return (t as unknown as (key: string, options?: Record<string, unknown>) => string)(key, options);
}

/** The key stems that have both a `.one` and an `.other` text (`tray.insight.days`, `flow.conn.long`). */
type Stem<K extends string, Suffix extends string> = K extends `${infer S}.${Suffix}` ? S : never;
export type CountKey = Stem<TranslationKey, "one"> & Stem<TranslationKey, "other">;

/**
 * What a count text's `%{name}` patterns take besides `n`: the generated declarations of both `<key>.one` and
 * `<key>.other`, so a pattern either of them has is required (and a name neither has is refused).
 */
type CountArgs<K extends CountKey> = Omit<KeyArgs<`${K}.one`> & KeyArgs<`${K}.other`>, "n">;

/**
 * `trCount`'s trailing arguments, as `TrRest` is `tr`'s: `args` where the texts have patterns besides `n` (all
 * of them required), left out or `undefined` where they have none (an object with a name is refused there), then
 * `locale`.
 */
type TrCountRest<K extends CountKey> = keyof CountArgs<K> extends never
  ? [args?: { readonly [name: string]: never }, locale?: LocaleTag]
  : [args: CountArgs<K>, locale?: LocaleTag];

/**
 * A text by count: `<key>.one` for 1, `<key>.other` otherwise (some languages write both alike). `%{n}` reads in
 * the language's own number format (`1,234`); the other patterns are as in `tr`, and checked against both texts.
 */
export function trCount<K extends CountKey>(key: K, n: number, ...rest: TrCountRest<K>): string {
  const [args, locale] = rest as [TextArgs | undefined, LocaleTag | undefined];
  const full = `${key}.${n === 1 ? "one" : "other"}` as TranslationKey;
  return (tr as (key: TranslationKey, args: TextArgs, locale?: LocaleTag) => string)(
    full,
    { ...args, n: formatNumber(n, locale) },
    locale,
  );
}

/**
 * What `Intl` formats for: the tag asked for, else the language shown (`app.lang`: `zh` or `en`, the two the
 * app carries data for). NSH's `Intl` knows a language other than English only when the app has its
 * translations; any other tag resolves to `en-US`, so a tag outside `locales/` reads as English here too.
 */
function intlTag(locale?: string): string {
  return locale || tr("app.lang");
}

const numberFormats = new Map<string, Intl.NumberFormat>();

/**
 * A whole number in the language's own grouping (`1,234`; the same in `zh` and `en`, and what a new language's
 * separators will follow). Not a replacement for the unit and rate texts below, which keep their own digits:
 * this is for counts. Invalid input reads as 0.
 */
export function formatNumber(value: number, locale?: string): string {
  const n = Number.isFinite(value) ? Math.round(value) : 0;
  const tag = intlTag(locale);
  try {
    let format = numberFormats.get(tag);
    if (!format) {
      format = new Intl.NumberFormat(tag, { maximumFractionDigits: 0 });
      numberFormats.set(tag, format);
    }
    return format.format(n);
  } catch {
    return String(n);
  }
}

/** What `Intl` writes of `date` with `options`, in UTC so no time zone moves the day. */
function intlName(options: Intl.DateTimeFormatOptions, date: Date, locale?: string): string {
  try {
    return new Intl.DateTimeFormat(intlTag(locale), { ...options, timeZone: "UTC" }).format(date);
  } catch {
    return "";
  }
}

/**
 * A comma-separated list the translations hold (`fmt.weekdays.compact`), `size` items long. The translations
 * are the source: they keep the compact shapes the layouts are made for (`Mo`, `3 月`), which `Intl` writes
 * otherwise (`M`, `3月`). A list that is cut short or missing falls back to `Intl`'s names for the rest, so a
 * language added without them still reads in its own words rather than as a number.
 */
function list(key: TranslationKey, size: number, intl: (index: number) => string, locale?: string): string[] {
  const items = tr(key, undefined, locale).split(",");
  return Array.from({ length: size }, (_, i) => items[i]?.trim() || intl(i));
}

/** 2024-01-01 was a Monday: `day` 0 is Monday. UTC noon, so no time zone moves the day. */
const weekdayDate = (day: number) => new Date(Date.UTC(2024, 0, 1 + day, 12));
/** `month` 0 is January. */
const monthDate = (month: number) => new Date(Date.UTC(2024, month, 1, 12));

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
  return list("fmt.weekdays.compact", 7, (i) => intlName({ weekday: "narrow" }, weekdayDate(i), locale), locale);
}

/** One compact weekday name, `day` 0 for Monday. */
export function weekdayCompact(day: number, locale?: string): string {
  return weekdays(locale)[day] ?? "";
}

/** A weekday name for a sentence (`周一`, `Mon`), `day` 0 for Monday. */
export function weekdayShort(day: number, locale?: string): string {
  return list("fmt.weekdays.short", 7, (i) => intlName({ weekday: "short" }, weekdayDate(i), locale), locale)[day] ?? "";
}

/** A month's full name (`3 月`, `March`), `month` 1 to 12. */
export function monthName(month: number, locale?: string): string {
  return list("fmt.months.long", 12, (i) => intlName({ month: "long" }, monthDate(i), locale), locale)[month - 1] ?? String(month);
}

/** A month's short name (`3 月`, `Mar`), `month` 1 to 12. */
export function monthShort(month: number, locale?: string): string {
  return list("fmt.months.short", 12, (i) => intlName({ month: "short" }, monthDate(i), locale), locale)[month - 1] ?? String(month);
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
