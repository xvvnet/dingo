// The tray's menu, tooltip, title and icon as plain data: pure, so tests can read them without a tray.
// The Mac's is the menu bar item; Windows' the notification area icon.

import type { ImageAsset } from "nsh";
import type { MenuItem, TrayTitleRun } from "nsh/desktop";
import type { Snapshot } from "./client";
import type { Point, RateUnit } from "./telemetry";
import connected from "./assets/tray-on.svg";
import failed from "./assets/tray-error.svg";
import idle from "./assets/tray-idle.svg";
import moving from "./assets/tray-busy.svg";
import winConnected from "./assets/tray-win-on.svg";
import winFailed from "./assets/tray-win-error.svg";
import winIdle from "./assets/tray-win-idle.svg";
import winMoving from "./assets/tray-win-busy.svg";
import { formatBytes, formatRate, shortRate, stateText, tr, truncate } from "./format";
import { IS_WINDOWS } from "./platform";

export interface TrayActions {
  busy: boolean;
  showWindow: () => void;
  openSettings: () => void;
  toggle: () => void;
  /** The desktop month: whether it is shown, and the switch. Left out, the menu has no entry for it. */
  desktopCalendar?: { shown: boolean; toggle: () => void };
}

/**
 * The label of the tray's primary action for this snapshot, and whether it can be chosen.
 * `locale` asks for a language other than the one shown (the menu and tooltip follow the one shown).
 */
export function trayAction(s: Snapshot, busy: boolean, locale?: string): { label: string; disabled: boolean; needsWindow: boolean } {
  if (!s.configured) return { label: tr("tray.action.connect", undefined, locale), disabled: true, needsWindow: false };
  if (!s.account) return { label: tr("tray.action.signIn", undefined, locale), disabled: false, needsWindow: true };
  switch (s.state) {
    case "connected":
      return { label: tr("tray.action.disconnect", undefined, locale), disabled: busy, needsWindow: false };
    case "connecting":
      // Cancelling stays possible while the connect itself is still running.
      return { label: tr("tray.action.cancel", undefined, locale), disabled: false, needsWindow: false };
    case "disconnecting":
      return { label: tr("tray.action.disconnecting", undefined, locale), disabled: true, needsWindow: false };
    default:
      return { label: tr("tray.action.connect", undefined, locale), disabled: busy, needsWindow: false };
  }
}

/** The current transfer rates in bytes per second. */
export interface TrayRates {
  upUnit?: RateUnit;
  downUnit?: RateUnit;
  up: number;
  down: number;
}

/** Peak download rate in each two-second interval of the last minute. */
export function trayBars(points: readonly Point[], now: number): number[] {
  const bars = new Array<number>(30).fill(0);
  for (let i = points.length - 1; i >= 0; i--) {
    const age = Math.max(0, now - points[i].at);
    const slot = bars.length - 1 - Math.floor(age / 2000);
    if (slot < 0) break;
    bars[slot] = Math.max(bars[slot], points[i].down);
  }
  return bars;
}

/** Windows cuts a notification area tooltip at 127 characters. */
export const TOOLTIP_MAX = 127;

/** The tooltip: the state, and while connected the live rates (Windows' icon shows no title, so they live here). */
export function trayTooltip(s: Snapshot, rates?: TrayRates, locale?: string): string {
  if (!s.configured) return tr("tray.status", { state: tr("tray.notConfigured", undefined, locale) }, locale);
  const state = stateText(s.state, locale);
  const text =
    rates && s.state === "connected"
      ? tr("tray.tooltip.rates", { state, down: formatRate(rates.down, rates.downUnit), up: formatRate(rates.up, rates.upUnit) }, locale)
      : tr("tray.status", { state }, locale);
  const chars = Array.from(text);
  return chars.length <= TOOLTIP_MAX ? text : `${chars.slice(0, TOOLTIP_MAX - 1).join("")}…`;
}

/** Figure space: as wide as a digit, so the rates keep the item's width steady. */
const PAD = "\u2007";

function column(text: string): string {
  return PAD.repeat(Math.max(0, 4 - text.length)) + text;
}

/**
 * The text beside the menu bar icon: both rates on one line, only while the tunnel is up.
 * AppKit gives a status item one line of the menu bar's font, so the two rates sit side by side.
 */
export function trayTitle(s: Snapshot, rates: TrayRates): TrayTitleRun[] {
  if (s.state !== "connected" || !s.account) return [];
  return [{ text: `↑${column(shortRate(rates.up, rates.upUnit))} ↓${column(shortRate(rates.down, rates.downUnit))}` }];
}

/** The menu's items, in the language shown (or `locale`). It is built inside an effect, so it is built again when the language changes. */
export function buildTrayMenu(s: Snapshot, a: TrayActions, locale?: string): MenuItem[] {
  const action = trayAction(s, a.busy, locale);
  const items: (MenuItem | false)[] = [
    { label: tr("tray.status", { state: s.configured ? stateText(s.state, locale) : tr("tray.notConfigured", undefined, locale) }, locale), disabled: true },
    s.state === "connected" && { label: `↑ ${formatBytes(s.uploaded)}   ↓ ${formatBytes(s.downloaded)}`, disabled: true },
    s.error !== null && { label: `⚠ ${truncate(s.error, 40)}`, disabled: true },
    { type: "separator" },
    {
      label: action.label,
      disabled: action.disabled,
      onSelect: action.needsWindow ? a.showWindow : a.toggle,
    },
    { type: "separator" },
    { label: tr("tray.menu.show", undefined, locale), onSelect: a.showWindow },
    !!a.desktopCalendar && s.configured && !!s.account && {
      label: tr(a.desktopCalendar.shown ? "tray.menu.calendarHide" : "tray.menu.calendarShow", undefined, locale),
      onSelect: a.desktopCalendar.toggle,
    },
    { label: tr("tray.menu.settings", undefined, locale), onSelect: a.openSettings },
    { type: "separator" },
    { label: tr("tray.menu.quit", undefined, locale), role: "quit" },
  ];
  return items.filter((item): item is MenuItem => item !== false);
}

/**
 * The tray icon: the Dingo head, whose look says the state. On the Mac a black SVG that macOS tints as a
 * template; Windows keeps an SVG's colors, so its set is drawn in colors that read on light and dark taskbars.
 */
export function trayIcon(state: Snapshot["state"], windows = IS_WINDOWS): ImageAsset {
  switch (state) {
    case "connected":
      return windows ? winConnected : connected;
    case "connecting":
    case "disconnecting":
      return windows ? winMoving : moving;
    case "error":
      return windows ? winFailed : failed;
    default:
      return windows ? winIdle : idle;
  }
}
