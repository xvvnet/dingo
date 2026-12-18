// Display helpers of the window's own (the shared byte and duration formats live in ../format).
// Words come from `t`, so what they return follows the app's language when read where it is shown.

import { t } from "nsh/i18n";

/** An elapsed span spoken for screen readers: "1 小时 2 分 9 秒", "1 hr 2 min 9 sec". */
export function speakElapsed(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  return [h && t("fmt.spokenHours", { n: String(h) }), (h || m) && t("fmt.spokenMinutes", { n: String(m) }), t("fmt.spokenSeconds", { n: String(s) })]
    .filter(Boolean)
    .join(" ");
}

/** A rate in bytes per second as number and unit: `{ n: "1.25", u: "MB/s" }`. */
export function rateParts(bytesPerSecond: number): { n: string; u: string } {
  const r = Number.isFinite(bytesPerSecond) && bytesPerSecond > 0 ? bytesPerSecond : 0;
  if (r >= 1024 * 1024) {
    const m = r / (1024 * 1024);
    return { n: m.toFixed(m >= 100 ? 0 : m >= 10 ? 1 : 2), u: "MB/s" };
  }
  if (r >= 1024) {
    const k = r / 1024;
    return { n: k.toFixed(k >= 100 ? 0 : 1), u: "KB/s" };
  }
  return { n: String(Math.round(r)), u: "B/s" };
}

/** A rate in one string: `1.25 MB/s`. */
export function formatRate(bytesPerSecond: number): string {
  const p = rateParts(bytesPerSecond);
  return `${p.n} ${p.u}`;
}

/** How long ago `ms` was, compactly: 现在 / now, 12 秒前 / 12 s ago, 3.5 分钟前 / 3.5 min ago. */
export function formatAgo(ms: number): string {
  const s = Math.max(0, ms) / 1000;
  if (s < 1) return t("fmt.now");
  if (s < 60) return t("fmt.agoSeconds", { n: String(Math.round(s)) });
  if (s < 3600) return t("fmt.agoMinutes", { n: (s / 60).toFixed(s < 600 ? 1 : 0) });
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return t("fmt.agoHours", { h: String(h), m: String(m) });
}

/** A span's length, compactly: 12 秒 / 12 s, 3 分 05 秒 / 3 min 05 s, 1 小时 02 分 / 1 h 02 min. */
export function formatSpan(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return t("fmt.spanSeconds", { s: String(s) });
  const m = Math.floor(s / 60);
  if (m < 60) return t("fmt.spanMinutes", { m: String(m), s: String(s % 60).padStart(2, "0") });
  return t("fmt.spanHours", { h: String(Math.floor(m / 60)), m: String(m % 60).padStart(2, "0") });
}
