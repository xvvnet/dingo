import { DRAFT_KEY } from "./constants";
import type { WireConfig } from "./types";

/* 草稿持久化(sessionStorage,与登录令牌同生命周期,键和结构沿用旧版)。
 * 草稿始终完整保存(含密码),这样同一会话内刷新后可以原样恢复;
 * 登出(组件卸载)时整体删除,不会带到下一次登录。 */

export interface StoredDraft {
  base: number;
  config: unknown;
  at: number;
  stripped?: boolean;
}

type DraftStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

function defaultStorage(): DraftStorage | null {
  try {
    return typeof sessionStorage === "undefined" ? null : sessionStorage;
  } catch {
    return null;
  }
}

export function readDraft(storage: DraftStorage | null = defaultStorage()): StoredDraft | null {
  try {
    const raw = storage?.getItem(DRAFT_KEY);
    if (!raw) return null;
    const d: unknown = JSON.parse(raw);
    if (d === null || typeof d !== "object") return null;
    const o = d as Record<string, unknown>;
    if (!o.config || typeof o.config !== "object" || typeof o.base !== "number") return null;
    return {
      base: o.base,
      config: o.config,
      at: typeof o.at === "number" ? o.at : Date.now(),
      stripped: o.stripped === true,
    };
  } catch {
    return null;
  }
}

export function writeDraft(base: number, config: WireConfig, storage: DraftStorage | null = defaultStorage()): void {
  try {
    storage?.setItem(DRAFT_KEY, JSON.stringify({ base, config, at: Date.now() }));
  } catch {
    /* 存储不可用时忽略 */
  }
}

export function dropDraft(storage: DraftStorage | null = defaultStorage()): void {
  try {
    storage?.removeItem(DRAFT_KEY);
  } catch {
    /* ignore */
  }
}
