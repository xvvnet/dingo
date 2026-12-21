// The desktop month: this month's traffic by day, as a small window on the desktop.
//
// It lives at NSH's `desktopIcon` window level: above the wallpaper, level with the desktop's
// icons and below every ordinary window, so it never covers one. It is off until the menu bar
// menu turns it on, shows only while signed in, and a click opens the menu bar panel at its month.

import { computed, effect, signal, Storage, Text, untracked, View, type Bounds } from "nsh";
import { ContentButton } from "./ui/controls/Button";
import { currentWindow, displays, isAvailable, Window } from "nsh/desktop";
import { snapshot } from "./client";
import { formatBytes, monthName, tr, trCount, weekdays } from "./format";
import { hourly, monthGrid } from "./telemetry";
import { heat, heatInk } from "./ui/heat";
import { colors, FONT_SIZE, RADIUS, SPACE } from "./ui/tokens";

// ── Whether it is on ───────────────────────────────────────────────────────────

const KEY = "desktopCalendar";
const on = signal(false);
/** Set by a change made before the stored choice came back: the stored one must not undo it. */
let touched = false;

/** Whether the user turned the desktop month on (it also needs a signed-in account to show). */
export function desktopCalendarOn(): boolean {
  return on();
}

/** Turns the desktop month on or off, and keeps the choice for the next launch. */
export function setDesktopCalendar(next: boolean): void {
  touched = true;
  on.set(next);
  Storage.setItem(KEY, next ? "1" : "0").catch(() => {});
}

/** Reads the kept choice: off unless the user turned it on. */
export function loadDesktopCalendar(): void {
  Storage.getItem(KEY).then(
    (value) => {
      if (!touched) on.set(value === "1");
    },
    () => {},
  );
}

function signedIn(): boolean {
  const s = snapshot();
  return s.configured && !!s.account;
}

// ── Geometry ───────────────────────────────────────────────────────────────────

const PAD = 14;
const CELL = 26;
const GAP = 3;
/** The gap kept between the window and the screen's edge. */
const MARGIN = 20;
export const CALENDAR_WIDTH = 7 * CELL + 6 * GAP + 2 * PAD;
/** Title row, weekday row, and the space around them. */
const HEAD_BLOCK = 18 + SPACE.compact + 12 + GAP;

/** The window's size for a month of `cells` cells (leading blanks included): as many rows as the month needs. */
export function calendarSize(cells: number): { width: number; height: number } {
  const rows = Math.max(4, Math.ceil(cells / 7));
  return { width: CALENDAR_WIDTH, height: PAD + HEAD_BLOCK + rows * CELL + (rows - 1) * GAP + PAD };
}

/** Where its top left goes: the lower right corner of the main display's usable area, clear of the Dock and menu bar. */
export function placeCalendar(
  size: { width: number; height: number },
  screens: readonly { visibleBounds: Bounds; primary: boolean }[],
): { x: number; y: number } {
  const home = screens.find((d) => d.primary) ?? screens[0];
  if (!home) return { x: MARGIN, y: 60 };
  const area = home.visibleBounds;
  const x = area.origin.x + area.size.width - size.width - MARGIN;
  const y = area.origin.y + area.size.height - size.height - MARGIN;
  return { x: Math.round(Math.max(area.origin.x + MARGIN, x)), y: Math.round(Math.max(area.origin.y + MARGIN, y)) };
}

// ── The window ─────────────────────────────────────────────────────────────────

/**
 * Render once beside the main window. `open` is called with a click on the calendar: it
 * opens the menu bar panel at this month. Only the desktop level is used: there is no
 * ordinary floating window as a fallback.
 */
export function DesktopCalendar(props: { open: () => void }) {
  if (!isAvailable) return null;
  const size = () => calendarSize(monthGrid(untracked(hourly), Date.now()).cells.length);
  return (
    <Window
      id="desktop-calendar"
      title={tr("tray.desktop.title")}
      open={on() && signedIn()}
      kind="popup"
      frame="none"
      transparent
      shadow={false}
      level="desktopIcon"
      workspaces="all"
      taskbar={false}
      focusable={false}
      activate={false}
      resizable={false}
      movable={false}
      minimizable={false}
      maximizable={false}
      closeOnEscape={false}
      closeOnBlur={false}
      defaultPosition={placeCalendar(size(), untracked(displays))}
      defaultSize={size()}
    >
      {() => <CalendarContent open={props.open} />}
    </Window>
  );
}

function CalendarContent(props: { open: () => void }) {
  const now = signal(Date.now());
  // The running day fills in, and the month rolls over at midnight.
  effect(() => {
    const timer = setInterval(() => now.set(Date.now()), 30_000);
    return () => clearInterval(timer);
  });
  const grid = computed(() => monthGrid(hourly(), now()));
  const size = computed(() => calendarSize(grid().cells.length));

  // The window follows the month's row count, and the display it sits on.
  const win = currentWindow();
  let applied = "";
  effect(() => {
    const next = size();
    const at = placeCalendar(next, displays());
    const key = `${next.height}:${at.x}:${at.y}`;
    if (key === applied) return;
    const first = applied === "";
    applied = key;
    if (first) return;
    untracked(() => win.setBounds({ origin: at, size: next }));
  });

  const summary = computed(() => {
    const g = grid();
    return g.activeDays > 0 ? trCount("tray.desktop.days", g.activeDays, { bytes: formatBytes(g.total) }) : tr("tray.desktop.none");
  });

  return (
    <ContentButton
      testID="desktop-calendar"
      accessibilityLabel={tr("tray.desktop.label", { month: monthName(grid().month), summary: summary() })}
      onPress={props.open}
      class="overflow-hidden border border-border"
      style={{ width: size().width, height: size().height, padding: PAD, borderRadius: RADIUS.control }}
      macos={{ backdrop: { material: "popover", blending: "behindWindow", state: "active" } }}
    >
      <View class="flex-row items-center" style={{ height: 18, marginBottom: SPACE.compact }}>
        <Text class="flex-1 font-semibold text-foreground" style={{ fontSize: FONT_SIZE.footnote }}>{monthName(grid().month)}</Text>
        <Text testID="desktop-summary" class="text-muted-foreground" style={{ fontSize: FONT_SIZE.micro, fontVariant: ["tabular-nums"] }}>
          {summary()}
        </Text>
      </View>
      <View class="flex-row" style={{ height: 12, gap: GAP, marginBottom: GAP }}>
        <Each of={weekdays()}>
          {(name) => (
            <View class="items-center" style={{ width: CELL }}>
              <Text class="text-muted-foreground" style={{ fontSize: FONT_SIZE.axis }}>{name()}</Text>
            </View>
          )}
        </Each>
      </View>
      <View style={{ gap: GAP }}>
        <Each of={[0, 1, 2, 3, 4, 5]}>
          {(row) => (
            <View class="flex-row" style={{ gap: GAP, display: row() * 7 < grid().cells.length ? "flex" : "none" }}>
              <Each of={[0, 1, 2, 3, 4, 5, 6]}>{(col) => <Day index={row() * 7 + col()} grid={grid} />}</Each>
            </View>
          )}
        </Each>
      </View>
    </ContentButton>
  );
}

function Day(props: { index: number; grid: () => ReturnType<typeof monthGrid> }) {
  const cell = computed(() => props.grid().cells[props.index]);
  const blank = computed(() => !cell() || cell().day === 0);
  /** Numbers read on the ramp: white on the dark end, brown on the pale end, muted where there is nothing. */
  const ink = computed(() => {
    const c = cell();
    return (c && heatInk(c.bytes, props.grid().max)) ?? colors().muted;
  });
  const marked = computed(() => !blank() && (cell().now || cell().bytes === null));
  return (
    <View
      testID={`desktop-day-${props.index}`}
      class="items-center justify-center"
      style={{
        width: CELL,
        height: CELL,
        borderRadius: RADIUS.cell,
        backgroundColor: blank() ? "transparent" : heat(cell().bytes, props.grid().max),
        borderWidth: marked() ? 1 : 0,
        borderColor: cell()?.now ? colors().brand : colors().line,
      }}
    >
      <If when={!blank()}>
        <Text style={{ fontSize: FONT_SIZE.axis, color: ink(), fontVariant: ["tabular-nums"] }}>
          {cell().day}
        </Text>
      </If>
    </View>
  );
}
