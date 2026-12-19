// 流向 on a phone. Only traffic summed by the hour goes to the service; connection details stay on the device, so
// the tab shows the hours: this week by hour and this month by day on the ember heat ramp, a day's hours on a page
// of its own, and the totals. Should native ever report connections recorded on the device, the desktop's
// flow view opens from here, shown on the device only.

import { computed, effect, signal, Text, View, type Signal } from "nsh";
import { Button } from "nsh/base";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { EMPTY_CELL, FUTURE_EDGE, heat } from "../desktop";
import { FlowView } from "../flow/Flow";
import { formatBytes, monthDay, monthName, tr, trCount, weekdayCompact, weekdays, weekdayShort } from "../format";
import { flows, hourly, monthGrid, partial, totals, weekGrid, type Hour, type MonthGrid, type WeekGrid } from "../telemetry";
import { Page, Row, Section, Segmented } from "./parts";
import { stacks } from "./state";
import { EMBER, palette } from "./theme";

type HeatView = "week" | "month";

/** Wall-clock time for the calendar views: the running hour fills in, and the grids roll over at midnight. */
function useMinute(): () => number {
  const now = signal(Date.now());
  effect(() => {
    const timer = setInterval(() => now.set(Date.now()), 30_000);
    return () => clearInterval(timer);
  });
  return now;
}

export function FlowHome() {
  const now = useMinute();
  const view = signal<HeatView>("week");
  const picked = signal<{ day: number; hour: number } | null>(null);
  const week = computed(() => weekGrid(hourly(), now()));
  const month = computed(() => monthGrid(hourly(), now()));
  const sums = computed(() => totals(hourly(), now()));
  const hasData = computed(() => hourly().some((h) => h.uploaded + h.downloaded > 0));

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
    <Page testID="mobile-flow">
      <Section
        title={view() === "week" ? t("mobile.flow.week") : monthName(month().month)}
        footer={flows().length > 0 ? t("mobile.flow.localOnly") : hasData() ? t("mobile.flow.aggregateOnly") : t("mobile.flow.empty")}
        testID="flow-heat"
      >
        <View class="p-3 gap-3">
          <Segmented
            testID="flow-view"
            label={t("mobile.flow.view")}
            options={[
              { id: "week" as const, label: t("mobile.flow.byHour") },
              { id: "month" as const, label: t("mobile.flow.byDay") },
            ]}
            value={view()}
            onChange={(next) => {
              view.set(next);
              picked.set(null);
            }}
          />
          <If when={view() === "week"} else={<MonthHeat grid={month} onOpen={openDay} />}>
            <WeekHeat grid={week} picked={picked} />
          </If>
          <Text testID="flow-insight" accessibilityLiveRegion="polite" class="text-[13px] min-h-[18px]" style={{ color: palette().muted }}>
            {insight()}
          </Text>
        </View>
      </Section>

      <Section title={t("mobile.flow.totals")} testID="flow-totals">
        <Row first label={t("mobile.overview.session")} value={formatBytes(snapshot().uploaded + snapshot().downloaded)} testID="flow-session" />
        <Row first={false} label={t("mobile.overview.today")} value={formatBytes(sums().today)} testID="flow-today" />
        <Row first={false} label={t("mobile.overview.month")} value={formatBytes(sums().month)} testID="flow-month" />
      </Section>

      <If when={flows().length > 0}>
        <Section footer={t("mobile.flow.connectionsHint")}>
          <Row first chevron label={t("mobile.flow.connections")} testID="flow-connections" onPress={() => stacks.flow.push({ page: "connections" })} />
        </Section>
      </If>
    </Page>
  );
}

const HOUR_COLS = Array.from({ length: 24 }, (_, i) => i);
const DAY_ROWS = [0, 1, 2, 3, 4, 5, 6];
const HOUR_MARKS = [0, 6, 12, 18];

function WeekHeat(props: { grid: () => WeekGrid; picked: Signal<{ day: number; hour: number } | null> }) {
  const label = 22;
  return (
    <View testID="flow-week" class="gap-[3px]">
      <View class="flex-row" style={{ paddingLeft: label + 3 }}>
        <Each of={HOUR_MARKS}>
          {(mark) => (
            <View style={{ flex: 6 }}>
              <Text class="text-[11px]" style={{ color: palette().muted }} maxFontSizeMultiplier={1.3}>
                {mark()}
              </Text>
            </View>
          )}
        </Each>
      </View>
      <Each of={DAY_ROWS}>
        {(day) => (
          <View class="flex-row items-center gap-[2px]" style={{ height: 22 }}>
            <View style={{ width: label + 1 }}>
              <Text class="text-[11px]" style={{ color: palette().muted }} maxFontSizeMultiplier={1.3}>
                {weekdayCompact(day())}
              </Text>
            </View>
            <Each of={HOUR_COLS}>
              {(hour) => {
                const cell = computed(() => props.grid().rows[day()][hour()]);
                const on = computed(() => props.picked()?.day === day() && props.picked()?.hour === hour());
                return (
                  <Button
                    testID={`flow-cell-${day()}-${hour()}`}
                    accessibilityLabel={tr("tray.cell.week", {
                      day: weekdayShort(day()),
                      hour: hour(),
                      value: cell().bytes === null ? tr("tray.cell.future") : formatBytes(cell().bytes ?? 0),
                    })}
                    selected={on()}
                    disabled={cell().bytes === null}
                    onPress={() => props.picked.set(on() ? null : { day: day(), hour: hour() })}
                    class="flex-1 self-stretch rounded-[3px]"
                    style={{
                      backgroundColor: heat(cell().bytes, props.grid().max),
                      borderWidth: cell().bytes === null || cell().now || on() ? 1 : 0,
                      borderColor: on() ? palette().ink : cell().now ? EMBER.deep : FUTURE_EDGE,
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

function MonthHeat(props: { grid: () => MonthGrid; onOpen: (day: number) => void }) {
  const rows = [0, 1, 2, 3, 4, 5];
  return (
    <View testID="flow-month" class="gap-1">
      <View class="flex-row gap-1">
        <Each of={weekdays()}>
          {(name) => (
            <View class="flex-1 items-center">
              <Text class="text-[11px]" style={{ color: palette().muted }} maxFontSizeMultiplier={1.3}>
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
                const strength = computed(() => {
                  const c = cell();
                  return !c || c.bytes === null || props.grid().max <= 0 ? 0 : Math.sqrt(c.bytes / props.grid().max);
                });
                const ink = computed(() => {
                  const c = cell();
                  if (!c || c.bytes === null || c.bytes === 0) return palette().muted;
                  return strength() > 0.6 ? "#FFFFFF" : "#3A1A0C";
                });
                return (
                  <Button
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
                    class="flex-1 rounded-[6px] items-center justify-center"
                    style={{
                      aspectRatio: 1.15,
                      backgroundColor: blank() ? "transparent" : heat(cell().bytes, props.grid().max),
                      borderWidth: !blank() && (cell().now || cell().bytes === null) ? 1 : 0,
                      borderColor: cell()?.now ? EMBER.deep : FUTURE_EDGE,
                    }}
                  >
                    <If when={!blank()}>
                      <Text class="text-[12px]" style={{ color: ink(), fontVariant: ["tabular-nums"] }} maxFontSizeMultiplier={1.3}>
                        {cell().day}
                      </Text>
                    </If>
                  </Button>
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
  return (
    <Page testID="mobile-day">
      <Section title={monthDay(props.month, props.day)} footer={total() > 0 ? t("mobile.flow.aggregateOnly") : null}>
        <If when={total() > 0} else={<Row first label={t("mobile.flow.dayEmpty")} testID="day-empty" />}>
          <Row first label={t("mobile.flow.dayTotal", { bytes: formatBytes(total()) })} testID="day-total" />
          <Each of={rows().filter((r) => r.up + r.down > 0)}>
            {(r) => (
              <View
                testID={`day-hour-${r().hour}`}
                accessible
                accessibilityLabel={`${t("mobile.flow.hourRow", { hour: String(r().hour) })} ${formatBytes(r().up + r().down)}`}
                class="flex-row items-center gap-3 ml-4 pr-4 min-h-[40px]"
                style={{ borderTopWidth: 0.5, borderColor: palette().line }}
              >
                <Text class="w-[46px] text-[14px] font-mono" style={{ color: palette().muted, fontVariant: ["tabular-nums"] }}>
                  {t("mobile.flow.hourRow", { hour: String(r().hour).padStart(2, "0") })}
                </Text>
                <View class="flex-1 flex-row h-[8px] rounded-full overflow-hidden" style={{ backgroundColor: EMPTY_CELL }}>
                  <View style={{ flex: max() > 0 ? r().down / max() : 0, backgroundColor: EMBER.mid }} />
                  <View style={{ flex: max() > 0 ? r().up / max() : 0, backgroundColor: "#5AC8FA" }} />
                  <View style={{ flex: max() > 0 ? 1 - (r().up + r().down) / max() : 1 }} />
                </View>
                <Text class="min-w-[72px] text-right text-[14px]" style={{ color: palette().ink, fontVariant: ["tabular-nums"] }}>
                  {formatBytes(r().up + r().down)}
                </Text>
              </View>
            )}
          </Each>
        </If>
      </Section>
    </Page>
  );
}

/** Connections recorded on this device, if native reports any: the desktop's flow view, on its light paper. */
export function ConnectionsPage() {
  return (
    <View testID="mobile-connections" class="flex-1" style={{ backgroundColor: "#F6F6F8" }}>
      <FlowView rows={flows} partial={partial} />
    </View>
  );
}
