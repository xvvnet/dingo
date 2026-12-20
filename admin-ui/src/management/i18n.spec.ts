import { describe, expect, it } from "vitest";
import { bytesParts, createI18n, translate } from "./i18n";
import { MESSAGES } from "./messages";

const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]!).sort();

describe("messages", () => {
  it("has non-empty Chinese and English text with matching placeholders", () => {
    for (const [key, [zh, en]] of Object.entries(MESSAGES)) {
      expect(zh.trim(), key).not.toBe("");
      expect(en.trim(), key).not.toBe("");
      expect(placeholders(zh), key).toEqual(placeholders(en));
    }
  });

  it("fills placeholders and keeps unknown ones visible", () => {
    expect(translate("en", "us.created", { d: "Jan 2" })).toBe("Created Jan 2");
    expect(translate("zh", "us.revTo", { r: 1, t: 2 })).toBe("修订 1 → 2");
    expect(translate("en", "us.revTo", { r: 1 })).toBe("Revision 1 → {t}");
  });
});

describe("formatting", () => {
  it("formats bytes with the unit apart", () => {
    expect(bytesParts(0)).toEqual(["0", "B"]);
    expect(bytesParts(1536)).toEqual(["1.50", "KB"]);
    expect(bytesParts(15 * 1024 * 1024)).toEqual(["15.0", "MB"]);
    expect(bytesParts(250 * 1024 ** 3)).toEqual(["250", "GB"]);
    expect(bytesParts(-5)).toEqual(["0", "B"]);
    expect(bytesParts(Number.NaN)).toEqual(["0", "B"]);
  });

  it("describes time since in both languages", () => {
    const now = Date.UTC(2026, 5, 15, 12);
    const en = createI18n("en");
    const zh = createI18n("zh");
    expect(en.ago(null, now)).toBe("Never");
    expect(zh.ago(null, now)).toBe("从未");
    expect(en.ago(now - 5_000, now)).toBe("Just now");
    expect(en.ago(now - 5 * 60_000, now)).toBe("5 min ago");
    expect(zh.ago(now - 3 * 3_600_000, now)).toBe("3 小时前");
    expect(en.ago(now - 86_400_000, now)).toBe("1 day ago");
    expect(en.ago(now - 3 * 86_400_000, now)).toBe("3 days ago");
    expect(en.ago(now - 60 * 86_400_000, now)).toMatch(/^[A-Z][a-z]{2} \d{1,2}, \d{4}$/);
  });

  it("formats dates and numbers per language", () => {
    const ms = new Date(2026, 0, 5, 9, 7, 3).getTime();
    expect(createI18n("en").day(ms)).toBe("Jan 5, 2026");
    expect(createI18n("zh").day(ms)).toBe("2026年1月5日");
    expect(createI18n("en").day(0)).toBe("—");
    expect(createI18n("en").dateLong(ms, true, new Date(2026, 5, 1))).toBe("Jan 5, 09:07:03");
    expect(createI18n("zh").dateLong(ms, false, new Date(2025, 5, 1))).toBe("2026年1月5日 09:07");
    expect(createI18n("en").num(1234567)).toBe("1,234,567");
    expect(createI18n("en").num(Number.NaN)).toBe("0");
  });
});
