import { TOKEN_KEY } from "../api/client";
import type { Language } from "../shared";

export const LANG_KEY = "dingo.admin.lang";
export const DRAFT_KEY = "dingo.admin.config-draft.v1";

// Storage may be blocked (private mode, policy); the shell must keep working without it.
function safely<T>(action: () => T, fallback: T): T {
  try {
    return action();
  } catch {
    return fallback;
  }
}

export const readToken = () => safely(() => sessionStorage.getItem(TOKEN_KEY) ?? "", "");
export const writeToken = (token: string) => safely(() => sessionStorage.setItem(TOKEN_KEY, token), undefined);
export const writeLanguage = (language: Language) => safely(() => localStorage.setItem(LANG_KEY, language), undefined);

// The language is a device preference and survives sign-out. The token and the unsaved
// configuration draft belong to one session and must not outlive it.
export function clearSessionStorage() {
  safely(() => sessionStorage.removeItem(TOKEN_KEY), undefined);
  safely(() => sessionStorage.removeItem(DRAFT_KEY), undefined);
}

// Page parameters (user filters and the like) stay in memory; the address never carries them.
export function clearHash() {
  safely(() => {
    if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  }, undefined);
}
