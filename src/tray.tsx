// The menu bar item and its panel (on Windows: the notification area icon and its panel).
//
// The icon carries the live rates beside it (Windows shows the icon alone: its tooltip carries them).
// A primary click opens the panel, a small borderless window set under the icon (above it, over a
// taskbar at the bottom): connect switch, live rate, this week by hour or this month by day, totals,
// and the window actions. A secondary click opens the plain menu, which on the Mac also turns the
// desktop month (desktop.tsx) on or off; Windows has no desktop month.

import { Canvas, computed, effect, Path2D, signal, Text, token, untracked, View, type Bounds, type Signal, type ViewRef } from "nsh";
import { Button as Pressable, Switch, Tab, Tabs } from "nsh/base";
import { currentWindow, displays, isAvailable, Menu, Tray, Window, type TrayClickEvent } from "nsh/desktop";
import { busy, snapshot, toggle } from "./client";
import { formatBytes, formatDuration, formatRate, monthDay, monthName, stateText, tr, trCount, truncate, weekdayCompact, weekdays, weekdayShort } from "./format";
import { hourly, monthGrid, measuredRates, series, totals, weekGrid, type MonthGrid, type WeekGrid } from "./telemetry";
import { DesktopCalendar, desktopCalendarOn, loadDesktopCalendar, setDesktopCalendar } from "./desktop";
import { heat, heatInk, ramp } from "./ui/heat";
import { Button } from "./ui/controls/Button";
import { RING } from "./ui/controls/base";
import { colors, concentric, EMBER, FONT_SIZE, HAIRLINE, RADIUS, segment, SPACE, status, TRACK_PADDING } from "./ui/tokens";
import { buildTrayMenu, trayAction, trayBars, trayIcon, trayTitle, trayTooltip } from "./trayMenu";
import { IS_WINDOWS, shortcutLabel } from "./platform";

// ── Panel geometry ─────────────────────────────────────────────────────────────

/** Panel width, and the content width inside its 16-point margins. */
export const PANEL_WIDTH = 324;
/** The height of the panel by what it shows: everything, a sign-in prompt, or only the window actions. */
export const PANEL_HEIGHT = { full: 478, login: 218, bare: 172 } as const;
const MARGIN = 16;
const GRID_HEIGHT = 128;
/** The gap kept between the panel and the screen's edge. */
const EDGE = 8;

type Mode = keyof typeof PANEL_HEIGHT;

function modeOf(s: { configured: boolean; account: string | null }): Mode {
  if (!s.configured) return "bare";
  return s.account ? "full" : "login";
}

interface Anchor {
  x: number;
  y: number;
}

type Screen = { bounds: Bounds; visibleBounds: Bounds; primary: boolean };

function homeOf(icon: Bounds | null, screens: readonly Screen[]): Screen | undefined {
  const centerX = icon ? icon.origin.x + icon.size.width / 2 : null;
  const centerY = icon ? icon.origin.y + icon.size.height / 2 : null;
  const inside = (d: Screen) =>
    centerX !== null && centerX >= d.bounds.origin.x && centerX < d.bounds.origin.x + d.bounds.size.width &&
    (centerY === null || (centerY >= d.bounds.origin.y && centerY < d.bounds.origin.y + d.bounds.size.height));
  return (
    screens.find(inside) ||
    (centerX !== null && screens.find((d) => centerX >= d.bounds.origin.x && centerX < d.bounds.origin.x + d.bounds.size.width)) ||
    screens.find((d) => d.primary) ||
    screens[0]
  );
}

/**
 * Whether the panel opens above the icon: an icon in the lower half of its display (Windows' taskbar at the
 * bottom). Where the system does not say where the icon is, the Mac's menu bar is at the top and Windows'
 * taskbar is taken to be where the display's usable area stops short of its edge (the bottom by default).
 */
export function panelOpensAbove(icon: Bounds | null, home: Screen | undefined, windows = IS_WINDOWS): boolean {
  if (!windows) return false;
  if (!home) return true;
  const display = home.bounds;
  if (icon) return icon.origin.y + icon.size.height / 2 > display.origin.y + display.size.height / 2;
  const area = home.visibleBounds;
  return area.origin.y <= display.origin.y;
}

/**
 * Where the panel's top left goes: centered under the icon (on Windows above it, over a bottom taskbar),
 * kept inside the display's usable area. `height` is the panel's, for placing it above.
 */
export function placePanel(icon: Bounds | null, screens: readonly Screen[], height: number = PANEL_HEIGHT.full, windows = IS_WINDOWS): Anchor {
  const centerX = icon ? icon.origin.x + icon.size.width / 2 : null;
  const home = homeOf(icon, screens);
  const above = panelOpensAbove(icon, home, windows);
  if (!home) {
    const x = icon ? Math.max(EDGE, (centerX ?? 0) - PANEL_WIDTH / 2) : EDGE;
    if (above) return { x: Math.round(x), y: Math.round(Math.max(EDGE, icon ? icon.origin.y - height - 4 : EDGE)) };
    return { x, y: icon ? icon.origin.y + icon.size.height + 4 : 30 };
  }
  const area = home.visibleBounds;
  const left = area.origin.x + EDGE;
  const right = area.origin.x + area.size.width - PANEL_WIDTH - EDGE;
  const wanted = centerX === null ? right : centerX - PANEL_WIDTH / 2;
  const x = Math.max(left, Math.min(Math.max(left, right), wanted));
  if (above) {
    const top = area.origin.y + EDGE;
    const bottom = area.origin.y + area.size.height - height - EDGE;
    const wantedY = icon ? Math.min(icon.origin.y - height - 4, bottom) : bottom;
    return { x: Math.round(x), y: Math.round(Math.max(top, wantedY)) };
  }
  const y = Math.max(area.origin.y + 4, icon ? icon.origin.y + icon.size.height + 4 : area.origin.y + 4);
  return { x: Math.round(x), y: Math.round(y) };
}

// ── State shared by the tray item and the panel ────────────────────────────────

/** `above`: placed above the icon, so a change of height moves its top to keep its bottom. */
const panel = signal<{ open: boolean; at: Anchor; above: boolean }>({ open: false, at: { x: 0, y: 0 }, above: false });
let actions = { showWindow: () => {}, openSettings: () => {} };
/** When the panel last closed: a click on the icon that closed it by blur must not reopen it. */
let closedAt = 0;
const REOPEN_GUARD_MS = 350;

function closePanel(): void {
  if (!untracked(panel).open) return;
  panel.set({ ...untracked(panel), open: false });
  closedAt = Date.now();
}

/** Where the icon was when last clicked: the desktop month opens the panel under it. */
let iconAt: Bounds | null = null;

/** A primary click on the icon (`icon` is where it is on screen, or null): opens the panel under it, or closes it. */
export function togglePanel(icon: Bounds | null): void {
  iconAt = icon ?? iconAt;
  if (untracked(panel).open) {
    closePanel();
    return;
  }
  // The click that blurred the panel closed it already: that click must not open it again.
  if (Date.now() - closedAt < REOPEN_GUARD_MS) return;
  openPanel(icon);
}

function openPanel(icon: Bounds | null): void {
  const screens = untracked(displays);
  const height = PANEL_HEIGHT[modeOf(untracked(snapshot))];
  panel.set({ open: true, at: placePanel(icon, screens, height), above: panelOpensAbove(icon, homeOf(icon, screens)) });
}

/** A click on the desktop month: the panel opens at this month. */
export function openMonth(): void {
  view.set("month");
  picked.set(null);
  hovered.set(null);
  if (untracked(panel).open) return;
  if (Date.now() - closedAt < REOPEN_GUARD_MS) return;
  openPanel(iconAt);
}

/** Installs the tray item and returns its cleanup. A no-op where there is no tray. */
export function setupTray(showWindow: () => void, openSettings: () => void): () => void {
  if (!isAvailable) return () => {};
  actions = { showWindow, openSettings };
  let disposed = false;
  // No desktop month on Windows.
  if (!IS_WINDOWS) loadDesktopCalendar();

  // Skip native menu updates when successive measurements have the same visible text.
  const tooltip = computed(() => trayTooltip(snapshot(), measuredRates()));
  const title = computed(() => trayTitle(snapshot(), measuredRates()), {
    equals: (a, b) => a[0]?.text === b[0]?.text,
  });
  effect(() => {
    if (disposed) return;
    const s = snapshot();
    const isBusy = busy();
    const calendar = IS_WINDOWS ? false : desktopCalendarOn();
    try {
      Tray.set({
        icon: trayIcon(s.state),
        tooltip: tooltip(),
        // Windows' notification area shows the icon alone: the tooltip carries the rates there.
        title: IS_WINDOWS ? undefined : title(),
        titlePlacement: "right",
        menu: buildTrayMenu(s, {
          busy: isBusy,
          showWindow,
          openSettings,
          toggle: () => void toggle(),
          desktopCalendar: IS_WINDOWS ? undefined : { shown: calendar, toggle: () => setDesktopCalendar(!calendar) },
        }),
        onClick: (event: TrayClickEvent) => togglePanel(event.bounds),
      });
    } catch (error) {
      console.warn("Dingo: the tray icon could not be set", error);
    }
  });

  return () => {
    disposed = true;
    actions = { showWindow: () => {}, openSettings: () => {} };
    closePanel();
    try {
      Tray.set(null);
    } catch {
      // Already gone with the app.
    }
  };
}

// ── The panel ──────────────────────────────────────────────────────────────────

/** Render once beside the main window. The panel is a window of its own that opens under the menu bar icon; the desktop month (off until chosen) is another. */
export function TrayPanel() {
  if (!isAvailable) return null;
  const height = computed(() => PANEL_HEIGHT[modeOf(snapshot())]);
  return (
    <>
    <If when={!IS_WINDOWS}>
      <DesktopCalendar open={openMonth} />
    </If>
    <Window
      id="tray-panel"
      title="Dingo"
      open={panel().open}
      onOpenChange={({ open }) => {
        if (!open) closePanel();
      }}
      kind="popup"
      frame="none"
      transparent
      shadow
      level="floating"
      taskbar={false}
      resizable={false}
      movable={false}
      minimizable={false}
      maximizable={false}
      closeOnEscape
      closeOnBlur
      defaultPosition={panel().at}
      defaultSize={{ width: PANEL_WIDTH, height: height() }}
    >
      {() => <PanelContent />}
    </Window>
    </>
  );
}

function PanelContent() {
  const s = computed(snapshot);
  const mode = computed(() => modeOf(s()));

  // The window follows the content class (signing in while the panel is open).
  const win = currentWindow();
  let applied: number = PANEL_HEIGHT[untracked(mode)];
  effect(() => {
    const next = PANEL_HEIGHT[mode()];
    if (next === applied) return;
    const grown = next - applied;
    applied = next;
    untracked(() => {
      // Above the icon the panel keeps its bottom edge where it was: it grows and shrinks upward.
      const state = win.state();
      const origin = panel().above && state ? { x: state.bounds.origin.x, y: Math.max(0, state.bounds.origin.y - grown) } : undefined;
      win.setBounds({ origin, size: { width: PANEL_WIDTH, height: next } });
    });
  });

  return (
    <View
      testID="tray-panel"
      class="overflow-hidden border border-border"
      style={{ width: PANEL_WIDTH, height: PANEL_HEIGHT[mode()], borderRadius: RADIUS.control, backgroundColor: IS_WINDOWS ? token("popover") : undefined }}
      macos={{ backdrop: { material: "popover", blending: "behindWindow", state: "active" } }}
    >
      <View class="pt-3 pb-1.5">
        <Head mode={mode} />
        <If when={mode() === "full"}>
          <Live />
          <Heat />
        </If>
        <If when={mode() === "login"}>
          <View class="px-4 pt-1 pb-2">
            <Button
              testID="tray-login"
              label={tr("tray.panel.signIn")}
              surface="glass"
              onPress={() => {
                closePanel();
                actions.showWindow();
              }}
            />
          </View>
        </If>
        <Actions />
      </View>
    </View>
  );
}

// ── Header ─────────────────────────────────────────────────────────────────────

const HEAD = "M4.5 3.5 L9.6 8.2 L14.4 8.2 L19.5 3.5 L19.5 11.6 C19.5 15.6 16.1 18.9 12 21 C7.9 18.9 4.5 15.6 4.5 11.6 Z";
const EYES = "M7.9 12.4 a1.4 1.6 0 1 0 2.8 0 a1.4 1.6 0 1 0 -2.8 0 Z M13.3 12.4 a1.4 1.6 0 1 0 2.8 0 a1.4 1.6 0 1 0 -2.8 0 Z";

/** The app tile: the dingo head cut out of an amber-to-ember rounded square. */
function Tile(props: { size: number }) {
  return (
    <Canvas
      accessibilityElementsHidden
      style={{ width: props.size, height: props.size }}
      draw={(cx, size) => {
        const w = size.width;
        const k = w / 24;
        cx.clearRect(0, 0, w, size.height);
        const fill = cx.createLinearGradient(0, 0, w * 0.34, w);
        fill.addColorStop(0, EMBER.light);
        fill.addColorStop(0.45, EMBER.mid);
        fill.addColorStop(1, EMBER.deep);
        cx.fillStyle = fill;
        cx.beginPath();
        cx.roundRect(0, 0, w, w, w * 0.28);
        cx.fill();
        cx.save();
        cx.translate(w * 0.17, w * 0.17);
        cx.scale(k * 0.66, k * 0.66);
        cx.fillStyle = colors().onAccent;
        cx.fill(new Path2D(`${HEAD} ${EYES}`), "evenodd");
        cx.restore();
      }}
    />
  );
}

/** The state's dot: the appearance's own danger, success and warning, and the muted ink while idle. */
function dotColor(state: string, failed: boolean): string {
  if (failed) return status().danger;
  if (state === "connected") return status().success;
  if (state === "connecting" || state === "disconnecting") return status().warning;
  return colors().muted;
}

function Head(props: { mode: () => Mode }) {
  const s = computed(snapshot);
  const on = computed(() => s().state === "connected");
  const moving = computed(() => s().state === "connecting" || s().state === "disconnecting");
  const failed = computed(() => !!s().error && (s().state === "error" || s().state === "disconnected"));
  // Elapsed time ticks only while the tunnel is up and the panel is on screen.
  const now = signal(Date.now());
  effect(() => {
    if (!on()) return;
    untracked(() => now.set(Date.now()));
    const timer = setInterval(() => now.set(Date.now()), 1000);
    return () => clearInterval(timer);
  });
  const elapsed = computed(() => (on() && s().connectedAt ? formatDuration(Math.max(0, now() - s().connectedAt!)) : ""));
  const line = computed(() => {
    if (!s().configured) return tr("tray.notConfigured");
    if (!s().account) return tr("tray.signedOut");
    if (failed()) return truncate(s().error ?? stateText(s().state), 30);
    return stateText(s().state);
  });
  const locked = computed(() => s().state === "disconnecting" || (busy() && s().state !== "connecting"));
  const switchOn = computed(() => on() || s().state === "connecting");
  // The Mac popover material can be much brighter than the dark popover token.
  const offTrack = IS_WINDOWS ? "bg-faint" : "bg-tray-switch-off";
  const onTrack = IS_WINDOWS ? "bg-brand" : "bg-tray-switch-on";
  const switchRing = IS_WINDOWS ? RING : "focus-visible:ring-2 focus-visible:ring-tray-switch-ring";
  const thumbInk = IS_WINDOWS ? "bg-white group-checked:bg-primary-foreground" : "bg-primary-foreground";
  return (
    <View class="flex-row items-center gap-2.5 px-4 pb-2.5">
      <Tile size={32} />
      <View class="flex-1 min-w-0">
        <Text class="font-semibold text-foreground" style={{ fontSize: FONT_SIZE.caption }}>Dingo</Text>
        <View class="flex-row items-center gap-1.5">
          <View testID="tray-dot" class="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: dotColor(s().state, failed()) }} />
          <Text
            testID="tray-state"
            class={`${failed() ? "text-destructive" : "text-muted-foreground"} line-clamp-1`}
            style={{ fontSize: FONT_SIZE.micro, fontVariant: ["tabular-nums"] }}
          >
            {elapsed() ? `${line()} · ${elapsed()}` : line()}
          </Text>
        </View>
      </View>
      <If when={props.mode() === "full"}>
        <Switch
          testID="tray-toggle"
          accessibilityLabel={tr("tray.panel.connect")}
          checked={switchOn()}
          disabled={locked()}
          onChange={() => void toggle()}
          class={`rounded-full ${switchOn() ? onTrack : offTrack} ${locked() ? "opacity-40" : moving() ? "opacity-70" : ""} ${switchRing}`}
          trackClass="h-6 w-10 flex-row items-center rounded-full p-0.5"
          thumbClass="group h-5 w-5 rounded-full checked:translate-x-4"
          thumb={<View testID="tray-toggle-thumb" class={`absolute inset-0 rounded-full ${thumbInk}`} />}
        />
      </If>
    </View>
  );
}

// ── Live rate ──────────────────────────────────────────────────────────────────

function Live() {
  const on = computed(() => snapshot().state === "connected");
  return (
    <View class="flex-row items-end gap-2.5 mx-4 mt-1 px-2.5 pt-2.5 pb-2 bg-foreground/5" style={{ borderRadius: RADIUS.control, height: 62 }}>
      <Canvas
        testID="tray-bars"
        accessibilityLabel={tr("tray.panel.bars")}
        style={{ flex: 1, height: 40 }}
        draw={(cx, size) => {
          cx.clearRect(0, 0, size.width, size.height);
          const idle = colors().fill;
          const bars = trayBars(on() ? series() : [], Date.now());
          const top = Math.max(250_000, ...bars) * 1.05;
          const step = size.width / bars.length;
          const bar = Math.max(1.5, step - 2);
          for (let i = 0; i < bars.length; i += 1) {
            const value = bars[i];
            const h = Math.max(2, (value / top) * (size.height - 2));
            cx.fillStyle = value > 0 ? ramp(0.18 + (value / top) * 0.85) : idle;
            cx.beginPath();
            cx.roundRect(i * step + (step - bar) / 2, size.height - h, bar, h, Math.min(1.5, bar / 2));
            cx.fill();
          }
        }}
      />
      <View class="items-end" style={{ minWidth: 92 }}>
        <Text testID="tray-down" class="font-semibold text-foreground" style={{ fontSize: FONT_SIZE.value, fontVariant: ["tabular-nums"] }}>
          {on() ? formatRate(measuredRates().down, measuredRates().downUnit) : "—"}
        </Text>
        <Text testID="tray-up" class="text-muted-foreground" style={{ fontSize: FONT_SIZE.micro, fontVariant: ["tabular-nums"] }}>
          {on() ? `↑ ${formatRate(measuredRates().up, measuredRates().upUnit)}` : "↑ —"}
        </Text>
      </View>
    </View>
  );
}

// ── Heat map ───────────────────────────────────────────────────────────────────

type Pick = { kind: "week"; day: number; hour: number } | { kind: "month"; index: number } | null;

const DAY_ROWS = [0, 1, 2, 3, 4, 5, 6];
const HOUR_COLS = Array.from({ length: 24 }, (_, i) => i);
const HOUR_MARKS = [0, 6, 12, 18];
const WEEK_COLUMNS = 24;
const MONTH_COLUMNS = 7;

const view = signal<"week" | "month">("week");
const picked = signal<Pick>(null);
const hovered = signal<Pick>(null);
/** The cell the keyboard focus is on (the grid's one Tab stop follows it), by its index in the grid. */
const weekFocus = signal<number | null>(null);
const monthFocus = signal<number | null>(null);

function same(a: Pick, b: Pick): boolean {
  if (a === null || b === null) return a === b;
  if (a.kind === "week" && b.kind === "week") return a.day === b.day && a.hour === b.hour;
  if (a.kind === "month" && b.kind === "month") return a.index === b.index;
  return false;
}

/**
 * Where an arrow key (or Home / End) takes the keyboard focus in a grid of `count` cells in rows of `columns`: the
 * next cell `usable` in that direction, within the row for left, right, Home and End. `from` when there is none, and
 * `null` for a key that does not move.
 */
export function gridMove(key: string, from: number, columns: number, count: number, usable: (index: number) => boolean = () => true): number | null {
  const first = Math.floor(from / columns) * columns;
  const last = Math.min(count, first + columns) - 1;
  const walk = (step: number, inside: (index: number) => boolean) => {
    for (let i = from + step; inside(i); i += step) if (usable(i)) return i;
    return from;
  };
  switch (key) {
    case "ArrowLeft":
      return walk(-1, (i) => i >= first);
    case "ArrowRight":
      return walk(1, (i) => i <= last);
    case "ArrowUp":
      return walk(-columns, (i) => i >= 0);
    case "ArrowDown":
      return walk(columns, (i) => i < count);
    case "Home":
      for (let i = first; i <= last; i += 1) if (usable(i)) return i;
      return from;
    case "End":
      for (let i = last; i >= first; i -= 1) if (usable(i)) return i;
      return from;
    default:
      return null;
  }
}

/** What a grid's key handler reads of a key press. */
export interface GridKey {
  key: string;
  modifiers: { control: boolean; alt: boolean; platform: boolean };
}

/**
 * The grid's keyboard: arrow keys, Home and End move the focus to the cell they name (with no shortcut modifier held).
 * Only the grid's one Tab stop takes `focus()` (a view that is not a stop stays unfocused), so the target becomes the
 * stop first, and the focus follows it in the same step: the Tab stop stays single, and it is where the focus is.
 */
function moveFocus(e: GridKey, stop: Signal<number | null>, columns: number, count: number, usable: (index: number) => boolean, cells: (ViewRef | undefined)[]): void {
  const at = untracked(stop);
  if (at === null || e.modifiers.control || e.modifiers.alt || e.modifiers.platform) return;
  const next = gridMove(e.key, at, columns, count, usable);
  if (next === null || next === at || !cells[next]) return;
  stop.set(next);
  cells[next]?.focus();
}

/**
 * The key handler of the grid on screen, for a test: hardware keys do not reach a view's `onKeyDown` in `nsh test`, so
 * it sends the grid the key itself, and the focus, the Tab stop and the picked cell are read from the real cells.
 */
export const gridKeys: { current: ((e: GridKey) => void) | null } = { current: null };

/** Offers `keys` as the grid's handler while the grid is mounted. */
function offerKeys(keys: (e: GridKey) => void): void {
  effect(() => {
    gridKeys.current = keys;
    return () => {
      if (gridKeys.current === keys) gridKeys.current = null;
    };
  });
}

const HEAT_VIEWS = ["week", "month"] as const;

export function Heat() {
  const now = signal(Date.now());
  // The running hour fills in, and the grid rolls over at midnight.
  effect(() => {
    const timer = setInterval(() => now.set(Date.now()), 30_000);
    return () => clearInterval(timer);
  });
  const week = computed(() => weekGrid(hourly(), now()));
  const month = computed(() => monthGrid(hourly(), now()));
  const sums = computed(() => totals(hourly(), now()));

  const choose = (next: "week" | "month") => {
    view.set(next);
    picked.set(null);
    hovered.set(null);
  };

  const insight = computed(() => {
    const shown = hovered() ?? picked();
    if (view() === "week") {
      const g = week();
      if (shown?.kind === "week") {
        const cell = g.rows[shown.day]?.[shown.hour];
        return cell ? tr("tray.insight.weekCell", { day: weekdayShort(shown.day), hour: shown.hour, bytes: formatBytes(cell.bytes ?? 0) }) : "";
      }
      return g.peak
        ? tr("tray.insight.peak", { day: weekdayShort(g.peak.day), from: g.peak.hour, to: g.peak.hour + 1 })
        : tr("tray.insight.noWeek");
    }
    const g = month();
    if (shown?.kind === "month") {
      const cell = g.cells[shown.index];
      return cell && cell.day > 0 ? tr("tray.insight.monthCell", { date: monthDay(g.month, cell.day), bytes: formatBytes(cell.bytes ?? 0) }) : "";
    }
    return g.activeDays > 0 ? trCount("tray.insight.days", g.activeDays, { bytes: formatBytes(g.total) }) : tr("tray.insight.noMonth");
  });

  return (
    <View>
      <View class="flex-row items-center gap-1.5 mx-4 mt-3 mb-1.5">
        <Text class="flex-1 font-semibold text-foreground" style={{ fontSize: FONT_SIZE.footnote }}>{view() === "week" ? tr("tray.heat.thisWeek") : monthName(month().month)}</Text>
        {/* Keep the thumb on the selected tab in this compact track. Tabs owns arrow keys and the single Tab stop. */}
        <Tabs
          testID="tray-view"
          accessibilityLabel={tr("tray.heat.view")}
          orientation="horizontal"
          class="flex-row"
          style={{ padding: TRACK_PADDING, borderRadius: RADIUS.compact, backgroundColor: segment().track }}
        >
          <Each of={HEAT_VIEWS}>
            {(option) => {
              const selected = () => view() === option();
              const label = () => option() === "week" ? tr("tray.heat.byHour") : tr("tray.heat.month");
              return (
                <Tab
                  testID={`tray-view-${option()}`}
                  accessibilityLabel={label()}
                  selected={selected()}
                  onPress={() => choose(option())}
                  class={`items-center justify-center ${RING}`}
                  style={{
                    paddingLeft: SPACE.control,
                    paddingRight: SPACE.control,
                    paddingTop: TRACK_PADDING,
                    paddingBottom: TRACK_PADDING,
                    borderRadius: concentric(RADIUS.compact, TRACK_PADDING),
                    backgroundColor: selected() ? segment().thumb : "transparent",
                  }}
                >
                  <Text class={selected() ? "font-semibold" : ""} style={{ fontSize: FONT_SIZE.micro, color: selected() ? segment().thumbInk : colors().ink }}>
                    {label()}
                  </Text>
                </Tab>
              );
            }}
          </Each>
        </Tabs>
      </View>
      <View class="mx-4" style={{ height: GRID_HEIGHT }}>
        <If when={view() === "week"} else={<MonthHeat grid={month} />}>
          <WeekHeat grid={week} />
        </If>
      </View>
      <Text testID="tray-insight" accessibilityLiveRegion="polite" class="mx-4 mt-2 text-muted-foreground line-clamp-1" style={{ fontSize: FONT_SIZE.micro, height: 15 }}>
        {insight()}
      </Text>
      <View class="flex-row mx-4 mt-3 pt-2.5 border-t border-border" style={{ borderTopWidth: HAIRLINE }}>
        <Stat id="tray-session" label={tr("tray.stat.session")} bytes={() => snapshot().uploaded + snapshot().downloaded} first />
        <Stat id="tray-today" label={tr("tray.stat.today")} bytes={() => sums().today} />
        <Stat id="tray-month" label={tr("tray.stat.month")} bytes={() => sums().month} />
      </View>
    </View>
  );
}

/** The weekday column of the week map: wider where the names are Latin (`tray.heat.dayColumn`). */
const dayColumn = (): number => Number(tr("tray.heat.dayColumn")) || 16;

/** The week's Tab stop before a cell has the focus: the running hour. */
function weekStop(g: WeekGrid): number {
  for (const day of DAY_ROWS) for (const hour of HOUR_COLS) if (g.rows[day]?.[hour]?.now) return day * WEEK_COLUMNS + hour;
  return 0;
}

/** The month's Tab stop before a cell has the focus: today, else the first day. */
function monthStop(g: MonthGrid): number {
  const today = g.cells.findIndex((c) => c.now && c.day > 0);
  if (today >= 0) return today;
  return Math.max(0, g.cells.findIndex((c) => c.day > 0));
}

function WeekHeat(props: { grid: () => WeekGrid }) {
  const cells: (ViewRef | undefined)[] = [];
  const stop = computed(() => weekFocus() ?? weekStop(props.grid()));
  const keys = (e: GridKey) => moveFocus(e, weekFocus, WEEK_COLUMNS, DAY_ROWS.length * WEEK_COLUMNS, () => true, cells);
  offerKeys(keys);
  return (
    <View
      role="group"
      accessibilityLabel={tr("tray.heat.thisWeek")}
      accessibilityHint={tr("tray.heat.keys")}
      class="flex-1"
      style={{ gap: 2 }}
      onKeyDown={keys}
    >
      <View class="flex-row" style={{ height: 14, paddingLeft: dayColumn() + 2 }}>
        <Each of={HOUR_MARKS}>
          {(mark) => (
            <View style={{ flex: 6 }}>
              <Text class="text-muted-foreground" style={{ fontSize: FONT_SIZE.micro }}>{mark()}</Text>
            </View>
          )}
        </Each>
      </View>
      <Each of={DAY_ROWS}>
        {(day) => (
          <View class="flex-1 flex-row" style={{ gap: 2 }}>
            <View style={{ width: dayColumn() }} class="justify-center">
              <Text class="text-muted-foreground" style={{ fontSize: FONT_SIZE.micro }}>{weekdayCompact(day())}</Text>
            </View>
            <Each of={HOUR_COLS}>{(hour) => <WeekCellView day={day()} hour={hour()} grid={props.grid} stop={stop} cells={cells} />}</Each>
          </View>
        )}
      </Each>
    </View>
  );
}

function WeekCellView(props: { day: number; hour: number; grid: () => WeekGrid; stop: () => number; cells: (ViewRef | undefined)[] }) {
  const self: Pick = { kind: "week", day: props.day, hour: props.hour };
  const index = props.day * WEEK_COLUMNS + props.hour;
  const cell = computed(() => props.grid().rows[props.day][props.hour]);
  const edge = computed(() => {
    if (same(picked(), self) || same(hovered(), self)) return colors().ink;
    if (cell().now) return colors().brand;
    return cell().bytes === null ? colors().line : "transparent";
  });
  return (
    <Pressable
      testID={`tray-cell-${props.day}-${props.hour}`}
      ref={(r: ViewRef) => (props.cells[index] = r)}
      focusable={props.stop() === index}
      selected={same(picked(), self)}
      accessibilityLabel={tr("tray.cell.week", {
        day: weekdayShort(props.day),
        hour: props.hour,
        value: cell().bytes === null ? tr("tray.cell.future") : formatBytes(cell().bytes ?? 0),
      })}
      class={`flex-1 ${RING}`}
      style={{
        borderRadius: RADIUS.cell,
        backgroundColor: heat(cell().bytes, props.grid().max),
        borderWidth: cell().bytes === null || cell().now || same(picked(), self) || same(hovered(), self) ? 1 : 0,
        borderColor: edge(),
      }}
      onPress={() => picked.set(same(picked(), self) ? null : self)}
      onMouseEnter={() => cell().bytes !== null && hovered.set(self)}
      onMouseLeave={() => same(hovered(), self) && hovered.set(null)}
      onFocusIn={() => {
        weekFocus.set(index);
        if (cell().bytes !== null) hovered.set(self);
      }}
      onFocusOut={() => same(hovered(), self) && hovered.set(null)}
    />
  );
}

function MonthHeat(props: { grid: () => MonthGrid }) {
  const rows = [0, 1, 2, 3, 4, 5];
  const cells: (ViewRef | undefined)[] = [];
  const stop = computed(() => monthFocus() ?? monthStop(props.grid()));
  const keys = (e: GridKey) => moveFocus(e, monthFocus, MONTH_COLUMNS, untracked(props.grid).cells.length, (i) => (untracked(props.grid).cells[i]?.day ?? 0) > 0, cells);
  offerKeys(keys);
  return (
    <View
      role="group"
      accessibilityLabel={monthName(props.grid().month)}
      accessibilityHint={tr("tray.heat.keys")}
      class="flex-1"
      style={{ gap: 2 }}
      onKeyDown={keys}
    >
      <View class="flex-row" style={{ height: 14, gap: 2 }}>
        <Each of={weekdays()}>
          {(name) => (
            <View class="flex-1 items-center">
              <Text class="text-muted-foreground" style={{ fontSize: FONT_SIZE.micro }}>{name()}</Text>
            </View>
          )}
        </Each>
      </View>
      <Each of={rows}>
        {(row) => (
          <View class="flex-1 flex-row" style={{ gap: 2, display: row() * 7 < props.grid().cells.length ? "flex" : "none" }}>
            <Each of={[0, 1, 2, 3, 4, 5, 6]}>
              {(col) => <MonthCellView index={row() * MONTH_COLUMNS + col()} grid={props.grid} stop={stop} cells={cells} />}
            </Each>
          </View>
        )}
      </Each>
    </View>
  );
}

function MonthCellView(props: { index: number; grid: () => MonthGrid; stop: () => number; cells: (ViewRef | undefined)[] }) {
  const self: Pick = { kind: "month", index: props.index };
  const cell = computed(() => props.grid().cells[props.index]);
  const blank = computed(() => !cell() || cell().day === 0);
  /** Numbers read on the ramp: white on the dark end, brown on the pale end, muted where there is nothing. */
  const dayInk = computed(() => {
    const c = cell();
    return (c && heatInk(c.bytes, props.grid().max)) ?? colors().muted;
  });
  const marked = computed(() => !blank() && (same(picked(), self) || same(hovered(), self) || cell().now || cell().bytes === null));
  const edge = computed(() => {
    if (same(picked(), self) || same(hovered(), self)) return colors().ink;
    return cell()?.now ? colors().brand : colors().line;
  });
  return (
    <If when={!blank()} else={<View testID={`tray-day-${props.index}`} class="flex-1" />}>
      <Pressable
        testID={`tray-day-${props.index}`}
        ref={(r: ViewRef) => (props.cells[props.index] = r)}
        focusable={props.stop() === props.index}
        selected={same(picked(), self)}
        accessibilityLabel={tr("tray.cell.month", {
          date: monthDay(props.grid().month, cell().day),
          value: cell().bytes === null ? tr("tray.cell.future") : formatBytes(cell().bytes ?? 0),
        })}
        class={`flex-1 items-center justify-center ${RING}`}
        style={{
          borderRadius: RADIUS.cell,
          backgroundColor: heat(cell().bytes, props.grid().max),
          borderWidth: marked() ? 1 : 0,
          borderColor: edge(),
        }}
        onPress={() => picked.set(same(picked(), self) ? null : self)}
        onMouseEnter={() => cell().bytes !== null && hovered.set(self)}
        onMouseLeave={() => same(hovered(), self) && hovered.set(null)}
        onFocusIn={() => {
          monthFocus.set(props.index);
          if (cell().bytes !== null) hovered.set(self);
        }}
        onFocusOut={() => same(hovered(), self) && hovered.set(null)}
      >
        <Text style={{ fontSize: FONT_SIZE.micro, color: dayInk() }}>
          {cell().day}
        </Text>
      </Pressable>
    </If>
  );
}

function Stat(props: { id: string; label: string; bytes: () => number; first?: boolean }) {
  return (
    <View
      testID={props.id}
      accessible
      accessibilityLabel={`${props.label} ${formatBytes(props.bytes())}`}
      class={`flex-1 ${props.first ? "" : "pl-2.5 border-l border-border"}`}
      style={props.first ? undefined : { borderLeftWidth: HAIRLINE }}
    >
      <Text class="text-muted-foreground" style={{ fontSize: FONT_SIZE.micro }}>{props.label}</Text>
      <Text class="font-semibold text-foreground" style={{ fontSize: FONT_SIZE.notice, fontVariant: ["tabular-nums"] }}>
        {formatBytes(props.bytes())}
      </Text>
    </View>
  );
}

// ── Window actions ─────────────────────────────────────────────────────────────

function Actions() {
  return (
    <View class="mt-2.5 mx-1.5 pt-1.5 border-t border-border" style={{ borderTopWidth: HAIRLINE }}>
      <Row
        testID="tray-open"
        label={tr("tray.panel.open")}
        onPress={() => {
          closePanel();
          actions.showWindow();
        }}
      />
      <Row
        testID="tray-settings"
        label={tr("tray.menu.settings")}
        hint={shortcutLabel(",")}
        onPress={() => {
          closePanel();
          actions.openSettings();
        }}
      />
      <View class="h-px mx-2.5 my-1 bg-border" style={{ height: HAIRLINE }} />
      <Row
        testID="tray-quit"
        label={tr("tray.menu.quit")}
        onPress={() => {
          closePanel();
          Menu.perform("quit");
        }}
      />
    </View>
  );
}

function Row(props: { testID: string; label: string; hint?: string; onPress: () => void }) {
  return (
    <Pressable
      testID={props.testID}
      accessibilityLabel={props.label}
      onPress={props.onPress}
      class={`group flex-row items-center px-2.5 hover:bg-brand ${RING}`}
      style={{ height: 26, borderRadius: RADIUS.compact }}
    >
      <Text class="flex-1 text-foreground group-hover:text-primary-foreground" style={{ fontSize: FONT_SIZE.caption }}>{props.label}</Text>
      <If when={props.hint}>{(hint) => <Text class="text-muted-foreground group-hover:text-primary-foreground" style={{ fontSize: FONT_SIZE.footnote }}>{hint()}</Text>}</If>
    </Pressable>
  );
}
