import { bytesParts, dateLong as formatDateLong, dayText, type Lang } from "../format";
import { MESSAGES, type MessageKey } from "./messages";

export type { Lang };
export { bytesParts };
export type Params = Record<string, string | number>;

export function translate(lang: Lang, key: MessageKey, params?: Params): string {
  const text: string = MESSAGES[key][lang === "en" ? 1 : 0];
  return params ? text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in params ? String(params[name]) : whole)) : text;
}

/** Language-bound formatting. Pure: `now` is injectable so tests need no fake timers. */
export function createI18n(lang: Lang) {
  const en = lang === "en";
  const nf = new Intl.NumberFormat(en ? "en-US" : "zh-CN");
  const t = (key: MessageKey, params?: Params) => translate(lang, key, params);
  const num = (n: number) => nf.format(Number.isFinite(n) ? n : 0);
  const day = (ms: number | null | undefined): string => (ms ? dayText(ms, lang) : "—");
  const dateLong = (ms: number, withSeconds = false, now: Date = new Date()): string =>
    formatDateLong(ms, lang, withSeconds, now.getTime());
  const ago = (ms: number | null | undefined, now: number = Date.now()): string => {
    if (!ms) return t("never");
    const s = (now - ms) / 1000;
    if (s < 60) return t("ago.now");
    if (s < 3600) return t("ago.min", { n: Math.floor(s / 60) });
    if (s < 86400) return t("ago.hr", { n: Math.floor(s / 3600) });
    if (s < 30 * 86400) {
      const n = Math.floor(s / 86400);
      return t(n === 1 ? "ago.day1" : "ago.days", { n });
    }
    return day(ms);
  };
  return { lang, t, num, day, dateLong, ago };
}

export type I18n = ReturnType<typeof createI18n>;
