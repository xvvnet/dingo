// `nsh test`: the locale-aware helpers of src/format.ts (typed translation keys, `Intl`-backed names and numbers).
//
// Findings these tests pin down, as measured on the locked NSH (0.10.0): `Intl` formats `en` and `zh` (the two
// languages `locales/` carries) in their own words; any other tag (`fr-FR`, `de-DE`) resolves to `en-US`;
// `Intl.PluralRules` is not available (so counts keep the `.one` / `.other` keys); numbers group alike in both.

import { addTranslations } from "nsh/i18n";
import { describe, expect, test } from "nsh/test";
import { formatBytes, formatNumber, formatRate, monthDay, monthName, monthShort, shortRate, tr, trCount, weekdayCompact, weekdays, weekdayShort } from "./src/format";

const WED = new Date(Date.UTC(2026, 2, 18, 12));
const intl = (tag: string, options: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat(tag, { ...options, timeZone: "UTC" }).format(WED);

describe("what NSH's Intl supports", () => {
  test("the app's two languages resolve to themselves, others to en-US", () => {
    expect(new Intl.DateTimeFormat("zh-CN").resolvedOptions().locale).toBe("zh-CN");
    expect(new Intl.DateTimeFormat("en").resolvedOptions().locale).toBe("en");
    expect(new Intl.DateTimeFormat("fr-FR").resolvedOptions().locale).toBe("en-US");
    expect(new Intl.NumberFormat("de-DE").format(1234.5)).toBe("1,234.5");
  });

  test("it names weekdays and months in Chinese and English, but has no PluralRules", () => {
    expect(intl("zh-CN", { weekday: "short" })).toBe("周三");
    expect(intl("zh-CN", { month: "long" })).toBe("三月");
    expect(intl("en", { weekday: "short" })).toBe("Wed");
    expect(intl("en", { month: "long" })).toBe("March");
    expect(() => new Intl.PluralRules("en").select(1)).toThrow();
  });
});

describe("names", () => {
  test("the sentence weekdays and the month names agree with Intl, so the translations cannot drift", () => {
    for (let day = 0; day < 7; day += 1) {
      const date = new Date(Date.UTC(2024, 0, 1 + day, 12));
      for (const [locale, tag] of [["zh-CN", "zh-CN"], ["en", "en"]] as const) {
        expect(weekdayShort(day, locale)).toBe(new Intl.DateTimeFormat(tag, { weekday: "short", timeZone: "UTC" }).format(date));
      }
    }
    for (let month = 1; month <= 12; month += 1) {
      const date = new Date(Date.UTC(2024, month - 1, 1, 12));
      expect(monthName(month, "en")).toBe(new Intl.DateTimeFormat("en", { month: "long", timeZone: "UTC" }).format(date));
      expect(monthShort(month, "en")).toBe(new Intl.DateTimeFormat("en", { month: "short", timeZone: "UTC" }).format(date));
    }
  });

  test("the compact shapes the layouts rely on stay the translations'", () => {
    expect(weekdays("zh-CN")).toEqual(["一", "二", "三", "四", "五", "六", "日"]);
    expect(weekdays("en")).toEqual(["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"]);
    expect(monthName(3, "zh-CN")).toBe("3 月");
    expect(monthDay(3, 18, "zh-CN")).toBe("3 月 18 日");
    expect(monthDay(3, 18, "en")).toBe("Mar 18");
    expect(weekdayCompact(9, "en")).toBe("");
    expect(monthName(13, "en")).toBe("13");
  });

  test("an item a translation lacks reads in Intl's name, not as a hole", () => {
    addTranslations({ zh: { "fmt.weekdays.short": "周一", "fmt.months.long": "1 月,2 月" } });
    try {
      expect(weekdayShort(0, "zh-CN")).toBe("周一");
      expect(weekdayShort(2, "zh-CN")).toBe("周三");
      expect(monthName(2, "zh-CN")).toBe("2 月");
      expect(monthName(3, "zh-CN")).toBe("三月");
    } finally {
      addTranslations({
        zh: {
          "fmt.weekdays.short": "周一,周二,周三,周四,周五,周六,周日",
          "fmt.months.long": "1 月,2 月,3 月,4 月,5 月,6 月,7 月,8 月,9 月,10 月,11 月,12 月",
        },
      });
    }
    expect(monthName(3, "zh-CN")).toBe("3 月");
  });
});

// Compile-time only (`nsh check` type checks this file; it is never called): `trCount` takes exactly the patterns
// its `.one` and `.other` texts declare besides `n`. Each `@ts-expect-error` fails the check if the call is let through.
function trCountTypes() {
  trCount("tray.insight.days", 2, { bytes: "1 MB" });
  trCount("tray.insight.days", 1, { bytes: 1 }, "en");
  trCount("flow.conn.long", 2);
  trCount("flow.conn.long", 2, undefined, "en");
  trCount("flow.conn.long", 2, {}, "en");
  // @ts-expect-error a pattern left out
  trCount("tray.insight.days", 2);
  // @ts-expect-error a pattern left out, though `locale` follows
  trCount("tray.insight.days", 2, undefined, "en");
  // @ts-expect-error a pattern left out of the object
  trCount("tray.insight.days", 2, {});
  // @ts-expect-error a pattern of the wrong name
  trCount("tray.insight.days", 2, { byte: "1 MB" });
  // @ts-expect-error a pattern of the wrong type
  trCount("tray.insight.days", 2, { bytes: {} });
  // @ts-expect-error a name the texts do not have
  trCount("tray.insight.days", 2, { bytes: "1 MB", extra: "x" });
  // @ts-expect-error `n` is the count itself
  trCount("tray.insight.days", 2, { bytes: "1 MB", n: 2 });
  // @ts-expect-error a text with no patterns besides `n` takes no names
  trCount("flow.conn.long", 1, { extra: "x" });
  // @ts-expect-error a key that is not a count text
  trCount("flow.conn.short", 2);
  // @ts-expect-error a key that does not exist
  trCount("flow.conn.nope", 2);
}
void trCountTypes;

describe("numbers", () => {
  test("counts group alike in both languages; invalid input reads as 0", () => {
    expect(formatNumber(1234567, "en")).toBe("1,234,567");
    expect(formatNumber(1234567, "zh-CN")).toBe("1,234,567");
    expect(formatNumber(999, "en")).toBe("999");
    expect(formatNumber(2.6, "en")).toBe("3");
    expect(formatNumber(Number.NaN, "en")).toBe("0");
    expect(formatNumber(Number.POSITIVE_INFINITY, "zh-CN")).toBe("0");
    expect(formatNumber(1234, "not a locale")).toBe("1234");
  });

  test("a count text reads its number grouped, and `.one` still wins for 1", () => {
    expect(trCount("flow.conn.long", 1, undefined, "en")).toBe("1 connection");
    expect(trCount("flow.conn.long", 2, undefined, "en")).toBe("2 connections");
    expect(trCount("flow.conn.long", 1234, undefined, "en")).toBe("1,234 connections");
    expect(trCount("flow.conn.long", 1234, undefined, "zh-CN")).toBe("1,234 条连接");
    expect(trCount("tray.insight.days", 12, { bytes: "3 MB" }, "en")).toBe("12 active days · 3 MB");
  });

  test("units and rates keep their own digits", () => {
    expect(formatBytes(1536)).toBe("1.50 KB");
    expect(formatBytes(12.34 * 1024 * 1024)).toBe("12.3 MB");
    expect(formatBytes(256 * 1024 ** 3)).toBe("256 GB");
    expect(formatRate(1536)).toBe("1.5 KB/s");
    expect(formatRate(1.25 * 1048576)).toBe("1.25 MB/s");
    expect(formatRate(3.4 * 1073741824)).toBe("3.40 GB/s");
    expect(shortRate(1.2 * 1048576)).toBe("1.2M");
  });

  test("tr keeps taking its language last", () => {
    expect(tr("fmt.duration.days", { days: 2, time: "01:02:03" }, "en")).toBe("2d 01:02:03");
    expect(tr("fmt.duration.days", { days: 2, time: "01:02:03" }, "zh-CN")).toBe("2天 01:02:03");
    expect(tr("fmt.now", undefined, "en")).toBe("now");
  });
});
