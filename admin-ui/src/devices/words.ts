import type { Lang } from "../format";

const WORDS = {
  device: ["设备", "Device"],
  all: ["全部设备", "All devices"],
  revoked: ["（已下线）", " (signed out)"],
  open: ["设备详情：{d}", "Device details: {d}"],
  copy: ["复制设备 ID", "Copy device ID"],
  copied: ["已复制", "Copied"],
} as const satisfies Record<string, readonly [string, string]>;

export function words(lang: Lang, key: keyof typeof WORDS, params: Record<string, string> = {}): string {
  return WORDS[key][lang === "en" ? 1 : 0].replace(/\{(\w+)\}/g, (whole, name: string) => params[name] ?? whole);
}
