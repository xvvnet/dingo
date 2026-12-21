// 流向 on a phone. Only traffic summed by the hour goes to the service; connection details stay on the device, so
// the tab shows the hours: this week by hour and this month by day on the ember heat ramp, a day's hours on a page
// of its own, and the totals. Should native ever report connections recorded on the device, the flow graph opens
// from here, shown on the device only: the desktop's model and drawing, in the system's grouped page.
//
// Every layout here follows the width the page really has (`onLayout`), not the screen's size class: an iPad
// mini in Split View or a Stage Manager window can be anywhere from a phone's width to a full landscape screen.

import { Canvas, cleanup, computed, effect, signal, Text, untracked, View, windowSize, type Signal } from "nsh";
import type { Bounds, CanvasRenderingContext2D, InputRef, MouseEvent, PressEvent } from "nsh";
import { Button as Pressable } from "nsh/base";
import { IconButton } from "../ui/controls/Button";
import { TextInput } from "../ui/controls/TextInput";
import { RING } from "../ui/controls/base";
import { TYPE } from "./theme";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { Icon, Lucide } from "../ui/icons/Icon";
import { FUTURE_EDGE, heat, heatInk, LIVE_WASH, tint } from "../ui/heat";
import {
  aggregate,
  applyPath,
  connections,
  DEFAULT_RANGE,
  detailParts,
  DIM_LABEL,
  displayLabel,
  formatClock,
  formatSpan,
  formatWeight,
  hitTest,
  labelSpace,
  layout,
  leftDim,
  normalize,
  pool,
  RANGES,
  recent,
  stepFor,
  stepText,
  type By,
  type Hit,
  type Item,
  type Layout,
  type LeftDim,
  type Metric,
  type Order,
  type RangeDef,
  type Step,
} from "../flow/model";
import { TABLE_LIMIT } from "../flow/model";
import { DARK, LIGHT, measureLabels, onSurface, paint, paintEmpty, summarize } from "../flow/paint";
import { formatBytes, monthDay, monthName, tr, trCount, weekdayCompact, weekdays, weekdayShort } from "../format";
import { flows, hourly, monthGrid, partial, totals, weekGrid, type Hour, type MonthGrid, type WeekGrid } from "../telemetry";
import { Page, Row, Section, Segmented, TextButton } from "./parts";
import { stacks } from "./state";
import { colors, FONT_SIZE, isDark, RADIUS, SPACE, status, traffic } from "../ui/tokens";

type HeatView = "week" | "month";

/**
 * The heat view's choices, built once. The segmented control keeps a segment for as long as its option object is the
 * same one, so these must not be made again on each render: a language change would then unmount and mount both
 * segments. The labels are getters, read where they are painted and named, so they follow the language.
 */
const VIEW_OPTIONS: readonly { id: HeatView; readonly label: string }[] = [
  {
    id: "week",
    get label() {
      return t("mobile.flow.byHour");
    },
  },
  {
    id: "month",
    get label() {
      return t("mobile.flow.byDay");
    },
  },
];

/** The widest the flow pages grow to on an iPad; the column the cards share below that. */
const PAGE_MAX = 980;

/** Wall-clock time for the calendar views: the running hour fills in, and the grids roll over at midnight. */
function useMinute(): () => number {
  const now = signal(Date.now());
  effect(() => {
    const timer = setInterval(() => now.set(Date.now()), 30_000);
    return () => clearInterval(timer);
  });
  return now;
}

/**
 * The width a view is laid out at, starting from a guess (the window less the page's margins, within `max`) so the
 * first frame is already close, then what layout gives.
 */
function useWidth(max: number, inset = 2 * SPACE.page): { width: () => number; onLayout: (e: { bounds: Bounds }) => void } {
  const width = signal(Math.max(0, Math.min(max, windowSize().width - inset)));
  return {
    width,
    onLayout: (e) => {
      const w = e.bounds.size.width;
      if (w > 0 && Math.abs(w - untracked(width)) > 0.5) width.set(w);
    },
  };
}

const clamp = (v: number, lo: number, hi: number) => Math.round(Math.min(hi, Math.max(lo, v)));

export function FlowHome() {
  const now = useMinute();
  const view = signal<HeatView>("week");
  const picked = signal<{ day: number; hour: number } | null>(null);
  const week = computed(() => weekGrid(hourly(), now()));
  const month = computed(() => monthGrid(hourly(), now()));
  const sums = computed(() => totals(hourly(), now()));
  const hasData = computed(() => hourly().some((h) => h.uploaded + h.downloaded > 0));
  const page = useWidth(PAGE_MAX);
  // From an iPad's full width the totals and the way to the connections sit beside the heat map.
  const split = computed(() => page.width() >= 760);

  const insight = computed(() => {
    if (view() === "week") {
      const g = week();
      const p = picked();
      const cell = p ? g.rows[p.day]?.[p.hour] : undefined;
      if (p && cell) return tr("tray.insight.weekCell", { day: weekdayShort(p.day), hour: p.hour, bytes: formatBytes(cell.bytes ?? 0) });
      return g.peak ? tr("tray.insight.peak", { day: weekdayShort(g.peak.day), from: g.peak.hour, to: g.peak.hour + 1 }) : tr("tray.insight.noWeek");
    }
    const g = month();
    return g.activeDays > 0 ? trCount("tray.insight.days", g.activeDays, { bytes: formatBytes(g.total) }) : tr("tray.insight.noMonth");
  });

  const openDay = (day: number) => {
    const d = new Date(now());
    stacks.flow.push({ page: "day", year: d.getFullYear(), month: d.getMonth() + 1, day });
  };

  return (
    <Page testID="mobile-flow" maxWidth={PAGE_MAX}>
      <View testID="flow-columns" onLayout={page.onLayout} class={split() ? "flex-row items-start" : undefined} style={{ gap: SPACE.section }}>
        <View style={split() ? { flex: 3, minWidth: 0 } : undefined}>
          <Section
            title={view() === "week" ? t("mobile.flow.week") : monthName(month().month)}
            footer={flows().length > 0 ? t("mobile.flow.localOnly") : hasData() ? t("mobile.flow.aggregateOnly") : t("mobile.flow.empty")}
            testID="flow-heat"
          >
            <View style={{ padding: SPACE.card, gap: SPACE.control }}>
              <Segmented
                testID="flow-view"
                label={t("mobile.flow.view")}
                options={VIEW_OPTIONS}
                value={view()}
                onChange={(next) => {
                  view.set(next);
                  picked.set(null);
                }}
              />
              <If when={view() === "week"} else={<MonthHeat grid={month} onOpen={openDay} />}>
                <WeekHeat grid={week} picked={picked} />
              </If>
              <Text testID="flow-insight" accessibilityLiveRegion="polite" class={`${TYPE.caption} min-h-[18px]`} style={{ color: colors().muted }}>
                {insight()}
              </Text>
            </View>
          </Section>
        </View>

        <View style={split() ? { gap: SPACE.section, flex: 2, minWidth: 0 } : { gap: SPACE.section }}>
          <Section title={t("mobile.flow.totals")} testID="flow-totals">
            <Row first label={t("mobile.overview.session")} value={formatBytes(snapshot().uploaded + snapshot().downloaded)} testID="flow-session" />
            <Row first={false} label={t("mobile.overview.today")} value={formatBytes(sums().today)} testID="flow-today" />
            <Row first={false} label={t("mobile.overview.month")} value={formatBytes(sums().month)} testID="flow-total-month" />
          </Section>

          <If when={flows().length > 0}>
            <Section>
              <Row
                first
                chevron
                label={t("mobile.flow.connections")}
                value={connections(flows().length)}
                accessibilityLabel={`${t("mobile.flow.connections")} ${connections(flows().length)}`}
                testID="flow-connections"
                onPress={() => stacks.flow.push({ page: "connections" })}
              />
            </Section>
          </If>
        </View>
      </View>
    </Page>
  );
}

/** What the page's margins and the heat card's padding take off the window's width, left and right. */
const HEAT_INSET = 2 * SPACE.page + 2 * SPACE.card;
const HOUR_COLS = Array.from({ length: 24 }, (_, i) => i);
const DAY_ROWS = [0, 1, 2, 3, 4, 5, 6];
const HOUR_MARKS = [0, 6, 12, 18];
/** The week's weekday column and the gap between its cells. */
const WEEK_LABEL = 24;
const WEEK_GAP = 2;

function WeekHeat(props: { grid: () => WeekGrid; picked: Signal<{ day: number; hour: number } | null> }) {
  // The card's padding and the page's margins come off the window for the first guess.
  const box = useWidth(PAGE_MAX - 2 * SPACE.card, HEAT_INSET);
  const cell = computed(() => Math.max(4, (box.width() - WEEK_LABEL - 24 * WEEK_GAP) / 24));
  // Taller than wide on a phone so a finger finds a cell; near square once the cells are wide.
  const rowHeight = computed(() => clamp(cell() + 4, 22, 30));
  // Where hour `h` starts, so the marks stand over their cells at any width.
  const at = (h: number) => WEEK_LABEL + WEEK_GAP + h * (cell() + WEEK_GAP);
  return (
    <View testID="flow-week" class="gap-[3px]" onLayout={box.onLayout}>
      <View testID="flow-week-marks" style={{ height: 14 }} accessibilityElementsHidden>
        <Each of={HOUR_MARKS}>
          {(mark) => (
            <Text class="absolute top-0" style={{ fontSize: FONT_SIZE.micro, left: at(mark()), color: colors().muted, fontVariant: ["tabular-nums"] }} maxFontSizeMultiplier={1.3}>
              {mark()}
            </Text>
          )}
        </Each>
      </View>
      <Each of={DAY_ROWS}>
        {(day) => (
          <View class="flex-row items-center" style={{ height: rowHeight(), gap: WEEK_GAP }}>
            <View style={{ width: WEEK_LABEL }}>
              <Text style={{ fontSize: FONT_SIZE.micro, color: colors().muted }} maxFontSizeMultiplier={1.3}>
                {weekdayCompact(day())}
              </Text>
            </View>
            <Each of={HOUR_COLS}>
              {(hour) => {
                const cell = computed(() => props.grid().rows[day()][hour()]);
                const on = computed(() => props.picked()?.day === day() && props.picked()?.hour === hour());
                return (
                  <Pressable
                    testID={`flow-cell-${day()}-${hour()}`}
                    accessibilityLabel={tr("tray.cell.week", {
                      day: weekdayShort(day()),
                      hour: hour(),
                      value: cell().bytes === null ? tr("tray.cell.future") : formatBytes(cell().bytes ?? 0),
                    })}
                    selected={on()}
                    disabled={cell().bytes === null}
                    onPress={() => props.picked.set(on() ? null : { day: day(), hour: hour() })}
                    class={`flex-1 self-stretch ${RING}`}
                    style={{
                      minWidth: 0,
                      borderRadius: RADIUS.cell,
                      backgroundColor: heat(cell().bytes, props.grid().max),
                      borderWidth: 1,
                      borderColor: cell().bytes === null ? FUTURE_EDGE : on() ? colors().ink : cell().now ? colors().brand : "transparent",
                    }}
                  />
                );
              }}
            </Each>
          </View>
        )}
      </Each>
    </View>
  );
}

const MONTH_GAP = 4;

function MonthHeat(props: { grid: () => MonthGrid; onOpen: (day: number) => void }) {
  const rows = [0, 1, 2, 3, 4, 5];
  const box = useWidth(PAGE_MAX - 2 * SPACE.card, HEAT_INSET);
  // Square-ish days on a phone; on an iPad's wide column they stop growing taller, so the month stays in view.
  const cellHeight = computed(() => clamp((box.width() - 6 * MONTH_GAP) / 7 / 1.15, 36, 58));
  return (
    <View testID="flow-month" class="gap-1" onLayout={box.onLayout}>
      <View class="flex-row gap-1">
        <Each of={weekdays()}>
          {(name) => (
            <View class="flex-1 items-center">
              <Text style={{ fontSize: FONT_SIZE.micro, color: colors().muted }} maxFontSizeMultiplier={1.3}>
                {name()}
              </Text>
            </View>
          )}
        </Each>
      </View>
      <Each of={rows}>
        {(row) => (
          <View class="flex-row gap-1" style={{ display: row() * 7 < props.grid().cells.length ? "flex" : "none" }}>
            <Each of={[0, 1, 2, 3, 4, 5, 6]}>
              {(col) => {
                const cell = computed(() => props.grid().cells[row() * 7 + col()]);
                const blank = computed(() => !cell() || cell().day === 0);
                // The number follows its cell's heat (the ramp is the same in both appearances); with no traffic it is the page's muted ink.
                const ink = computed(() => heatInk(cell()?.bytes ?? null, props.grid().max) ?? colors().muted);
                return (
                  <Pressable
                    testID={`flow-day-${row() * 7 + col()}`}
                    accessible={!blank()}
                    accessibilityLabel={
                      blank()
                        ? ""
                        : tr("tray.cell.month", {
                            date: monthDay(props.grid().month, cell().day),
                            value: cell().bytes === null ? tr("tray.cell.future") : formatBytes(cell().bytes ?? 0),
                          })
                    }
                    accessibilityHint={blank() || cell().bytes === null ? null : t("mobile.flow.openDay")}
                    disabled={blank() || cell().bytes === null}
                    onPress={() => props.onOpen(cell().day)}
                    class={`flex-1 items-center justify-center active:opacity-70 ${RING}`}
                    style={{
                      minWidth: 0,
                      borderRadius: RADIUS.compact,
                      height: cellHeight(),
                      backgroundColor: blank() ? "transparent" : heat(cell().bytes, props.grid().max),
                      borderWidth: !blank() && (cell().now || cell().bytes === null) ? 1 : 0,
                      borderColor: cell()?.now ? colors().brand : FUTURE_EDGE,
                    }}
                  >
                    <If when={!blank()}>
                      <Text style={{ fontSize: FONT_SIZE.footnote, color: ink(), fontVariant: ["tabular-nums"] }} maxFontSizeMultiplier={1.3}>
                        {cell().day}
                      </Text>
                    </If>
                  </Pressable>
                );
              }}
            </Each>
          </View>
        )}
      </Each>
    </View>
  );
}

/** One local day's hours: what `hourly` has for it, hour by hour. */
export function dayHours(hours: readonly Hour[], year: number, month: number, day: number): { hour: number; up: number; down: number }[] {
  const out = HOUR_COLS.map((hour) => ({ hour, up: 0, down: 0 }));
  for (const h of hours) {
    const d = new Date(h.at);
    if (d.getFullYear() !== year || d.getMonth() + 1 !== month || d.getDate() !== day) continue;
    out[d.getHours()].up += h.uploaded;
    out[d.getHours()].down += h.downloaded;
  }
  return out;
}

/** A day of the month, hour by hour: download in ember, upload in cold blue. */
export function DayPage(props: { year: number; month: number; day: number }) {
  const rows = computed(() => dayHours(hourly(), props.year, props.month, props.day));
  const max = computed(() => Math.max(0, ...rows().map((r) => r.up + r.down)));
  const total = computed(() => rows().reduce((n, r) => n + r.up + r.down, 0));
  const series = computed(() => ({ ...traffic(), liveWash: tint(traffic().live, LIVE_WASH) }));
  const box = useWidth(640);
  // With the room, each hour also reads its download and upload: the figures the bar's two colors stand for.
  const split = computed(() => box.width() >= 520);
  return (
    <Page testID="mobile-day">
      <View onLayout={box.onLayout}>
        <Section title={monthDay(props.month, props.day)} footer={total() > 0 ? t("mobile.flow.aggregateOnly") : null}>
          <If when={total() > 0} else={<Row first label={t("mobile.flow.dayEmpty")} testID="day-empty" />}>
            <Row first label={t("mobile.flow.dayTotal", { bytes: formatBytes(total()) })} testID="day-total" />
            <Each of={rows().filter((r) => r.up + r.down > 0)}>
              {(r) => (
                <View
                  testID={`day-hour-${r().hour}`}
                  accessible
                  accessibilityLabel={`${t("mobile.flow.hourRow", { hour: String(r().hour) })} ${formatBytes(r().up + r().down)}, ↓ ${formatBytes(r().down)}, ↑ ${formatBytes(r().up)}`}
                  class="flex-row items-center min-h-[44px]"
                  style={{ gap: SPACE.control, marginLeft: SPACE.card, paddingRight: SPACE.card, borderTopWidth: 0.5, borderColor: colors().line }}
                >
                  <Text class="w-[46px] font-mono" style={{ fontSize: FONT_SIZE.notice, color: colors().muted, fontVariant: ["tabular-nums"] }}>
                    {t("mobile.flow.hourRow", { hour: String(r().hour).padStart(2, "0") })}
                  </Text>
                  <View class="flex-1 flex-row h-[8px] overflow-hidden" style={{ backgroundColor: colors().fill, borderRadius: RADIUS.pill, minWidth: 40 }}>
                    <View testID={`day-hour-${r().hour}-bar-down`} style={{ flex: max() > 0 ? r().down / max() : 0, backgroundColor: series().down }} />
                    <View testID={`day-hour-${r().hour}-bar-up`} style={{ flex: max() > 0 ? r().up / max() : 0, backgroundColor: series().up }} />
                    <View style={{ flex: max() > 0 ? 1 - (r().up + r().down) / max() : 1 }} />
                  </View>
                  <If when={split()}>
                    <Text testID={`day-hour-${r().hour}-down`} class={`w-[84px] text-right ${TYPE.caption}`} style={{ color: colors().muted, fontVariant: ["tabular-nums"] }}>
                      {`↓ ${formatBytes(r().down)}`}
                    </Text>
                    <Text class={`w-[84px] text-right ${TYPE.caption}`} style={{ color: colors().muted, fontVariant: ["tabular-nums"] }}>
                      {`↑ ${formatBytes(r().up)}`}
                    </Text>
                  </If>
                  <Text class="min-w-[72px] text-right" style={{ fontSize: FONT_SIZE.notice, color: colors().ink, fontVariant: ["tabular-nums"] }}>
                    {formatBytes(r().up + r().down)}
                  </Text>
                </View>
              )}
            </Each>
          </If>
        </Section>
      </View>
    </Page>
  );
}

// ── connections recorded on the device ───────────────────────────────────────────────────────────

const DIMS: readonly { id: LeftDim; readonly label: string }[] = [
  {
    id: "policy",
    get label() {
      return DIM_LABEL.policy;
    },
  },
  {
    id: "rule",
    get label() {
      return DIM_LABEL.rule;
    },
  },
  {
    id: "domain",
    get label() {
      return DIM_LABEL.domain;
    },
  },
];

type Hover = { k: "node"; key: string } | { k: "link"; s: string; t: string };

function hoverKey(h: Hit): Hover {
  return h.kind === "node" ? { k: "node", key: h.node.key } : { k: "link", s: h.link.s.key, t: h.link.t.key };
}

function sameHover(a: Hover | null, b: Hover | null): boolean {
  if (a === b) return true;
  if (!a || !b || a.k !== b.k) return false;
  if (a.k === "node") return a.key === (b as typeof a).key;
  const l = b as typeof a;
  return a.s === l.s && a.t === l.t;
}

function resolve(h: Hover | null, lay: Layout): Hit | null {
  if (!h) return null;
  if (h.k === "node") {
    const n = lay.left.find((x) => x.key === h.key) ?? lay.right.find((x) => x.key === h.key);
    return n ? { kind: "node", node: n } : null;
  }
  const l = lay.links.find((x) => x.s.key === h.s && x.t.key === h.t);
  return l ? { kind: "link", link: l } : null;
}

/** The graph's ink on the card it sits on: the page's own surface (ink, muted ink, card) over the graph's strengths. */
const graphTheme = computed(() => onSurface(isDark() ? DARK : LIGHT, colors()));

/**
 * Connections recorded on this device, if native reports any: the desktop's flow graph and its drill-down
 * (search, range, dimension, metric, the path of what was opened), on a page that scrolls as one under the
 * system's header, with touch-sized controls and the list of connections as grouped rows.
 */
export function ConnectionsPage() {
  const range = signal<RangeDef["id"]>(DEFAULT_RANGE);
  const metric = signal<Metric>("bytes");
  const query = signal("");
  let search: InputRef | undefined;
  const by = signal<By>("auto");
  const path = signal<Step[]>([]);
  const hover = signal<Hover | null>(null);
  const pointer = signal<{ x: number; y: number } | null>(null);
  const outline = signal("");
  const box = useWidth(PAGE_MAX);

  // The range edge moves every few seconds (rows leave it slowly), the elapsed time of open connections every second.
  const edge = signal(Date.now());
  const second = signal(Date.now());
  effect(() =>
    untracked(() => {
      const slow = setInterval(() => edge.set(Date.now()), 5000);
      const fast = setInterval(() => second.set(Date.now()), 1000);
      return () => {
        clearInterval(slow);
        clearInterval(fast);
      };
    }),
  );

  const items = computed(() => normalize(flows()));
  const rangeMs = computed(() => RANGES.find((r) => r.id === range())?.ms ?? Infinity);
  const base = computed(() => pool(items(), edge(), rangeMs(), query()));
  const scoped = computed(() => applyPath(base(), path()));
  const dim = computed(() => leftDim(by(), base(), path()));
  const agg = computed(() => aggregate(scoped(), dim(), metric()));
  const table = computed(() => recent(scoped(), TABLE_LIMIT));

  const searching = () => query().trim() !== "";
  const dirty = () => path().length > 0 || searching();
  const emptyText = () =>
    items().length === 0
      ? tr("flow.empty.none")
      : base().length === 0
        ? searching()
          ? tr("flow.empty.match")
          : tr("flow.empty.range")
        : scoped().length === 0
          ? tr("flow.empty.match")
          : tr("flow.empty.idle");

  // Two controls a line once they both keep their labels whole; the list's columns as the desktop's from a
  // tablet's width, two lines a connection below it.
  const pair = computed(() => box.width() >= 540);
  const columns = computed(() => box.width() >= 600);
  const ruleColumn = computed(() => box.width() >= 720);
  const spanColumn = computed(() => box.width() >= 820);
  const graphHeight = computed(() => clamp(box.width() * 0.5, 220, 420));

  // The canvas keeps its last layout for hit tests and its last order so refreshes do not reshuffle.
  let current: Layout | null = null;
  let order: Order | null = null;
  let cached: { agg: unknown; w: number; h: number; lang: string; lay: Layout } | null = null;

  const draw = (cx: CanvasRenderingContext2D, size: { width: number; height: number }) => {
    const a = agg();
    const hov = hover();
    const ptr = pointer();
    if (a.total <= 0) {
      current = null;
      cached = null;
      paintEmpty(cx, size.width, size.height, emptyText(), graphTheme());
      queueMicrotask(() => outline.set(""));
      return;
    }
    const lang = tr("flow.lang");
    let lay: Layout;
    if (cached && cached.agg === a && cached.w === size.width && cached.h === size.height && cached.lang === lang) lay = cached.lay;
    else {
      lay = layout(a, size.width, size.height, { prev: order });
      const need = measureLabels(cx, lay);
      const room = labelSpace(size.width, need.l, need.r);
      if (room.labelL !== lay.labelL || room.labelR !== lay.labelR) lay = layout(a, size.width, size.height, { prev: order, ...room });
      cached = { agg: a, w: size.width, h: size.height, lang, lay };
      order = lay.order;
    }
    current = lay;
    paint(cx, lay, { hit: resolve(hov, lay), pointer: ptr, theme: graphTheme() });
    const text = summarize(lay);
    queueMicrotask(() => {
      if (outline() !== text) outline.set(text);
    });
  };

  const push = (steps: Step[]) => {
    let next = path();
    for (const step of steps) {
      const same = next.findIndex((h) => h.dim === step.dim);
      if (same < 0) next = [...next, step];
      else {
        // Narrowing a step already taken (opening a tail, then its tail) replaces it instead of piling up.
        const held = new Set(next[same]!.values);
        const narrower = step.values.length < held.size && step.values.every((v) => held.has(v));
        if (narrower) next = next.map((h, i) => (i === same ? step : h));
      }
    }
    if (next !== path()) path.set(next);
    hover.set(null);
    pointer.set(null);
  };

  const press = (e: PressEvent) => {
    const lay = current;
    if (!lay) return;
    const hit = hitTest(lay, e.position.x, e.position.y);
    if (!hit) return;
    if (hit.kind === "node") push([stepFor(hit.node, hit.node.side === 0 ? lay.leftDim : "outbound")]);
    else push([stepFor(hit.link.s, lay.leftDim), stepFor(hit.link.t, "outbound")]);
  };

  // A trackpad or mouse on an iPad: the hovered node or ribbon lights up with its figures.
  const move = (e: MouseEvent) => {
    const lay = current;
    const hit = lay ? hitTest(lay, e.position.x, e.position.y) : null;
    const next = hit ? hoverKey(hit) : null;
    if (!sameHover(next, hover())) hover.set(next);
    if (next) pointer.set({ x: e.position.x, y: e.position.y });
    else if (pointer()) pointer.set(null);
  };

  const leave = () => {
    hover.set(null);
    pointer.set(null);
  };

  const chooseDim = (d: LeftDim) => {
    by.set(d);
    path.set(path().filter((s) => s.dim !== d));
  };

  cleanup(() => {
    current = null;
  });

  const series = computed(() => ({ ...traffic(), liveWash: tint(traffic().live, LIVE_WASH) }));
  const live = () => series().live;
  const summary = () => `${partial() ? "≥ " : ""}${connections(agg().connections)} · ${formatBytes(agg().bytes)}`;

  return (
    <Page testID="mobile-connections" maxWidth={PAGE_MAX}>
      <View style={{ gap: SPACE.section }} onLayout={box.onLayout}>
        <View style={{ gap: SPACE.control }}>
          <TextInput
            testID="flow-search"
            ref={(node: InputRef) => (search = node)}
            kind="search"
            returnKey="search"
            label={tr("flow.a11y.search")}
            placeholder={tr("flow.search.placeholder")}
            value={query()}
            onChange={(value) => query.set(value)}
            trailing={
              <If when={query() !== ""}>
                <IconButton
                  testID="flow-search-clear"
                  variant="plain"
                  icon={Lucide.X}
                  label={tr("flow.clear")}
                  onPress={() => {
                    query.set("");
                    search?.focus();
                  }}
                />
              </If>
            }
          />
          <View class={pair() ? "flex-row" : undefined} style={{ gap: SPACE.control }}>
            <View style={pair() ? { flex: 1, minWidth: 0 } : undefined}>
              <Segmented testID="flow-range" label={tr("flow.a11y.range")} options={RANGES} value={range()} onChange={(id) => range.set(id)} />
            </View>
            <View style={pair() ? { flex: 1, minWidth: 0 } : undefined}>
              <Segmented testID="flow-dim" label={tr("flow.a11y.dim")} options={DIMS} value={dim()} onChange={chooseDim} />
            </View>
          </View>
        </View>

        <If when={dirty()}>
          <View testID="flow-path" class="flex-row flex-wrap items-center" style={{ gap: SPACE.compact }}>
            <Each of={path()} key={(s, i) => `${i}:${s.dim}:${s.label}`}>
              {(step, index) => (
                <Pressable
                  testID={`flow-step-${index()}`}
                  accessibilityLabel={tr("flow.a11y.step", { dim: DIM_LABEL[step().dim], label: stepText(step()) })}
                  onPress={() => path.set(path().slice(0, index()))}
                  hitSlop={SPACE.compact}
                  class={`min-h-[32px] flex-row items-center gap-1.5 active:opacity-60 ${RING}`}
                  style={{
                    backgroundColor: colors().accentSoft,
                    borderRadius: RADIUS.pill,
                    paddingLeft: SPACE.control,
                    paddingRight: SPACE.control,
                    maxWidth: "100%",
                  }}
                >
                  <Text class={`line-clamp-1 ${TYPE.caption} shrink`} style={{ color: colors().ink }}>
                    {`${DIM_LABEL[step().dim]} · ${stepText(step())}`}
                  </Text>
                  <Icon icon={Lucide.X} size={12} strokeWidth={2.4} color={() => colors().accent} />
                </Pressable>
              )}
            </Each>
            <View class="flex-row">
              <If when={path().length > 0}>
                <TextButton testID="flow-back" label={tr("flow.back")} onPress={() => path.set(path().slice(0, -1))} />
              </If>
              <TextButton
                testID="flow-clear"
                label={tr("flow.clear")}
                onPress={() => {
                  path.set([]);
                  query.set("");
                }}
              />
            </View>
          </View>
        </If>

        <View style={{ gap: SPACE.compact }}>
          <View class="flex-row flex-wrap items-center" style={{ columnGap: SPACE.control, rowGap: SPACE.compact }}>
            <View style={{ width: 150 }}>
              <Segmented testID="flow-metric" label={tr("flow.a11y.metric")} options={METRICS} value={metric()} onChange={(id) => metric.set(id)} />
            </View>
            <View class="flex-1 flex-row items-center justify-end" style={{ gap: SPACE.compact, minWidth: 110 }}>
              <If when={partial()}>
                <View
                  testID="flow-partial"
                  class="h-[22px] justify-center"
                  style={{ backgroundColor: series().liveWash, borderRadius: RADIUS.pill, paddingLeft: SPACE.compact, paddingRight: SPACE.compact }}
                >
                  <Text class="line-clamp-1" style={{ fontSize: FONT_SIZE.micro, color: live() }}>
                    {tr("flow.partial")}
                  </Text>
                </View>
              </If>
              <Text testID="flow-summary" class={`${TYPE.caption} line-clamp-1`} style={{ color: colors().muted, fontVariant: ["tabular-nums"] }}>
                {summary()}
              </Text>
            </View>
          </View>
          <View
            testID="flow-graph"
            class="overflow-hidden"
            style={{ backgroundColor: colors().card, borderRadius: RADIUS.card, paddingTop: SPACE.compact, paddingBottom: SPACE.compact }}
          >
            <Canvas
              testID="flow-canvas"
              accessibilityLabel={tr("flow.a11y.canvas", { dim: DIM_LABEL[dim()], total: formatWeight(metric(), agg().total) })}
              accessibilityDescription={outline()}
              draw={draw}
              onPress={press}
              onMouseMove={move}
              onMouseLeave={leave}
              style={{ height: graphHeight(), cursor: hover() ? "pointer" : "default" }}
            />
          </View>
        </View>

        <Section footer={scoped().length > TABLE_LIMIT ? tr("flow.more", { limit: TABLE_LIMIT, total: scoped().length }) : null} testID="flow-table">
          <If when={table().length > 0} else={<Row first label={emptyText()} testID="flow-empty" />}>
            <If when={columns()}>
              <View class="flex-row items-center" style={{ gap: SPACE.control, marginLeft: SPACE.card, paddingRight: SPACE.card, paddingTop: SPACE.compact, paddingBottom: SPACE.compact }}>
                <Head width={72}>{tr("flow.col.ended")}</Head>
                <Head grow>{tr("flow.col.domain")}</Head>
                <If when={ruleColumn()}>
                  <Head width={120}>{tr("flow.col.rule")}</Head>
                </If>
                <Head width={120}>{tr("flow.col.exit")}</Head>
                <If when={spanColumn()}>
                  <Head width={72} right>
                    {tr("flow.col.duration")}
                  </Head>
                </If>
                <Head width={80} right>
                  {tr("flow.col.traffic")}
                </Head>
              </View>
            </If>
            <Each of={table()} key={(r) => r.id}>
              {(row, index) => (
                <ConnectionRow
                  item={row()}
                  first={index() === 0 && !columns()}
                  now={second()}
                  live={live()}
                  columns={columns()}
                  rule={ruleColumn()}
                  span={spanColumn()}
                />
              )}
            </Each>
          </If>
        </Section>
      </View>
    </Page>
  );
}

const METRICS: readonly { id: Metric; readonly label: string }[] = [
  {
    id: "bytes",
    get label() {
      return tr("flow.metric.bytes");
    },
  },
  {
    id: "count",
    get label() {
      return tr("flow.metric.count");
    },
  },
];

function Head(props: { width?: number; grow?: boolean; right?: boolean; children: string }) {
  return (
    <View style={props.grow ? { flex: 1, minWidth: 0 } : { width: props.width }}>
      <Text class="line-clamp-1" style={{ fontSize: FONT_SIZE.footnote, color: colors().muted, textAlign: props.right ? "right" : "left" }}>
        {props.children}
      </Text>
    </View>
  );
}

/** One connection: in columns as on the desktop with the room, else the name and traffic over its route and time. */
function ConnectionRow(props: { item: Item; first: boolean; now: number; live: string; columns: boolean; rule: boolean; span: boolean }) {
  const it = () => props.item;
  const name = () => (it().count > 1 ? `${displayLabel("domain", it().domain)} ×${it().count}` : displayLabel("domain", it().domain));
  const detail = () => detailParts(it()).join(" · ");
  const bad = () => it().status === "failed" || it().status === "timeout" || it().status === "blocked";
  const when = () => (it().active ? tr("flow.row.active") : formatClock(it().endedAt, props.now));
  const traffic = () => (it().bytes > 0 ? formatBytes(it().bytes) : "—");
  const exit = () => displayLabel("outbound", it().outbound);
  const rule = () => displayLabel("rule", it().rule);
  const route = () => [exit(), rule(), detail()].filter((s) => s !== "").join(" · ");
  const label = () => [name(), traffic(), when(), exit(), rule(), props.span ? formatSpan(it(), props.now) : "", detail()].filter((s) => s !== "").join(", ");
  const timeColor = () => (it().active ? props.live : colors().muted);
  return (
    <View
      testID={`flow-row-${it().id}`}
      accessible
      accessibilityLabel={label()}
      class="min-h-[44px] justify-center"
      style={{
        marginLeft: SPACE.card,
        paddingRight: SPACE.card,
        paddingTop: SPACE.compact,
        paddingBottom: SPACE.compact,
        borderTopWidth: props.first ? 0 : 0.5,
        borderColor: colors().line,
      }}
    >
      <If
        when={props.columns}
        else={
          <View class="gap-0.5">
            <View class="flex-row items-baseline" style={{ gap: SPACE.control }}>
              <Text class={`flex-1 min-w-0 ${TYPE.value} line-clamp-1`} style={{ color: colors().ink }}>
                {name()}
              </Text>
              <Text style={{ fontSize: FONT_SIZE.notice, color: it().bytes > 0 ? colors().ink : colors().muted, fontVariant: ["tabular-nums"] }}>
                {traffic()}
              </Text>
            </View>
            <View class="flex-row items-baseline" style={{ gap: SPACE.control }}>
              <Text testID={`flow-detail-${it().id}`} class={`flex-1 min-w-0 ${TYPE.caption} line-clamp-1`} style={{ color: bad() ? status().danger : colors().muted }}>
                {route()}
              </Text>
              <Text class={TYPE.caption} style={{ color: timeColor(), fontVariant: ["tabular-nums"] }}>
                {when()}
              </Text>
            </View>
          </View>
        }
      >
        <View class="flex-row items-center" style={{ gap: SPACE.control }}>
          <Text class={`w-[72px] ${TYPE.caption} line-clamp-1`} style={{ color: timeColor(), fontVariant: ["tabular-nums"] }}>
            {when()}
          </Text>
          <View class="flex-1 min-w-0">
            <Text class="line-clamp-1" style={{ fontSize: FONT_SIZE.notice, color: colors().ink }}>
              {name()}
            </Text>
            <If when={detail() !== ""}>
              <Text testID={`flow-detail-${it().id}`} class="line-clamp-1" style={{ fontSize: FONT_SIZE.footnote, color: bad() ? status().danger : colors().muted, fontVariant: ["tabular-nums"] }}>
                {detail()}
              </Text>
            </If>
          </View>
          <If when={props.rule}>
            <Text class={`w-[120px] ${TYPE.caption} line-clamp-1`} style={{ color: colors().muted }}>
              {rule()}
            </Text>
          </If>
          <Text class={`w-[120px] ${TYPE.caption} line-clamp-1`} style={{ color: colors().ink }}>
            {exit()}
          </Text>
          <If when={props.span}>
            <Text class={`w-[72px] text-right ${TYPE.caption}`} style={{ color: timeColor(), fontVariant: ["tabular-nums"] }}>
              {formatSpan(it(), props.now)}
            </Text>
          </If>
          <Text class="w-[80px] text-right" style={{ fontSize: FONT_SIZE.notice, color: it().bytes > 0 ? colors().ink : colors().muted, fontVariant: ["tabular-nums"] }}>
            {traffic()}
          </Text>
        </View>
      </If>
    </View>
  );
}
