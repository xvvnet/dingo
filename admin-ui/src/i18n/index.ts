import type { Language } from "../shared";
import { LANG_KEY } from "../shell/storage";

export type { Language };

const messages = {
  zh: {
    title: "Dingo 管理",
    navMain: "主导航",
    overview: "概览",
    live: "实时",
    connections: "连接",
    logs: "日志",
    users: "用户",
    config: "配置",
    service: "服务",
    signOut: "退出",
    switchTo: "切换到 {name}",
    token: "管理令牌",
    signIn: "登录",
    tokenEmpty: "请输入管理令牌",
    sessionExpired: "登录已失效，请重新输入管理令牌",
    invalidResponse: "服务器响应格式错误",
    loading: "加载中",
    retry: "重试",
    reload: "重新加载",
    failed: "出了点问题",
    dismiss: "关闭",
    notifications: "通知",
  },
  en: {
    title: "Dingo Admin",
    navMain: "Main navigation",
    overview: "Overview",
    live: "Live",
    connections: "Connections",
    logs: "Logs",
    users: "Users",
    config: "Config",
    service: "Service",
    signOut: "Sign out",
    switchTo: "Switch to {name}",
    token: "Admin token",
    signIn: "Sign in",
    tokenEmpty: "Enter the admin token",
    sessionExpired: "Session expired. Enter the admin token again.",
    invalidResponse: "Invalid server response",
    loading: "Loading",
    retry: "Retry",
    reload: "Reload",
    failed: "Something went wrong",
    dismiss: "Dismiss",
    notifications: "Notifications",
  },
} as const;

export type MessageKey = keyof typeof messages.en;
export type Translator = (key: MessageKey, params?: Record<string, string | number>) => string;

export const LANGUAGE_NAMES: Record<Language, string> = { zh: "中文", en: "English" };
export const LANGUAGE_TAGS: Record<Language, string> = { zh: "zh-CN", en: "en" };

export function isLanguage(value: unknown): value is Language {
  return value === "zh" || value === "en";
}

// A saved choice wins; otherwise follow the browser's first language.
export function detectLanguage(): Language {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (isLanguage(saved)) return saved;
  } catch {
    // Storage can be blocked; fall through to the browser language.
  }
  const first = (typeof navigator === "undefined" ? "" : navigator.languages?.[0] ?? navigator.language ?? "");
  return /^zh(?![a-z])/i.test(first) ? "zh" : "en";
}

export function createTranslator(language: () => Language): Translator {
  return (key, params) => {
    const text: string = messages[language()][key];
    return params ? text.replace(/\{(\w+)\}/g, (whole, name: string) => String(params[name] ?? whole)) : text;
  };
}
