import { createMemo } from "solid-js";
import { createI18n, type Lang } from "./i18n";

/** Reactive wrappers: every call reads `lang()`, so JSX that uses them follows the language. */
export function useI18n(lang: () => Lang) {
  const current = createMemo(() => createI18n(lang()));
  return {
    lang,
    t: ((...args) => current().t(...args)) as ReturnType<typeof createI18n>["t"],
    num: (n: number) => current().num(n),
    day: (ms: number | null | undefined) => current().day(ms),
    dateLong: (ms: number, withSeconds?: boolean) => current().dateLong(ms, withSeconds),
    ago: (ms: number | null | undefined) => current().ago(ms),
  };
}
