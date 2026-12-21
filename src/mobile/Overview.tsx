// 概览 on a phone: the live card (state, switch, download rate, the waveform and its range), a light card in the
// light and the desktop's dark glass in the dark, then the traffic of this session, today and this month on the
// system's grouped cards.

import { computed, effect, signal, Text, View, windowSize, type Signal } from "nsh";
import { t } from "nsh/i18n";
import { dismissError, refresh, snapshot } from "../client";
import { formatBytes } from "../format";
import { activeTcp, hourly, measuredRates, rates, totals } from "../telemetry";
import { ConnectSwitch, elapsed, elapsedText, StatusLight, tunnel, useClock } from "../ui/connection";
import { formatRate, rateParts, speakElapsed } from "../ui/format";
import { DingoMark } from "../ui/glyphs";
import { Icon, Lucide } from "../ui/icons/Icon";
import { RANGES, Wave, type Range } from "../ui/Wave";
import { Banner, Card, Page, Row, Section, Segmented } from "./parts";
import { isDark, liveInk, palette, SPACE, TYPE } from "./theme";

/** The page column's widest; from `SPLIT_AT` of it (the column as laid out, not the window) the figures sit beside the live card. */
const PAGE_MAX = 980;
const SPLIT_AT = 680;
/** The gap between the two columns, as between any two cards. */
const GAP = SPACE.section;
/** The card's own padding, left and right. */
const INSET = { paddingLeft: SPACE.card, paddingRight: SPACE.card } as const;

export function Overview() {
  const now = useClock();
  const range = signal<Range>("1m");
  const pulling = signal(false);
  // Today and this month roll over with the clock even while the tunnel is down.
  const day = signal(Date.now());
  effect(() => {
    const timer = setInterval(() => day.set(Date.now()), 60_000);
    return () => clearInterval(timer);
  });
  const sums = computed(() => totals(hourly(), Math.max(day(), now())));
  const off = computed(() => snapshot().state === "disconnected" || snapshot().state === "error");
  // What the page really has: a split or Stage Manager window is narrower than the screen's size class says.
  const width = signal(Math.min(PAGE_MAX, windowSize().width - 2 * SPACE.page));
  const split = computed(() => width() >= SPLIT_AT);
  const cardWidth = computed(() => (split() ? ((width() - GAP) * 3) / 5 : width()));

  const pull = () => {
    pulling.set(true);
    void refresh().finally(() => pulling.set(false));
  };

  return (
    <Page testID="mobile-overview" maxWidth={PAGE_MAX} onRefresh={pull} refreshing={pulling()}>
      <If when={tunnel.failed() ? snapshot().error : null}>
        {(m) => <Banner testID="overview-error" message={m()} dismissLabel={t("mobile.overview.dismiss")} onDismiss={dismissError} />}
      </If>
      <View
        testID="overview-columns"
        class={split() ? "flex-row items-start" : undefined}
        style={{ gap: GAP }}
        onLayout={(e) => {
          const w = e.bounds.size.width;
          if (w > 0 && Math.abs(w - width()) > 0.5) width.set(w);
        }}
      >
        <View style={split() ? { flex: 3, minWidth: 0 } : undefined}>
          <LiveCard now={now} range={range} width={cardWidth()} />
        </View>
        <View style={split() ? { gap: SPACE.section, flex: 2, minWidth: 0 } : { gap: SPACE.section }}>
          <Section title={t("mobile.overview.traffic")} testID="overview-traffic">
            <Row first label={t("mobile.overview.session")} value={off() ? "—" : formatBytes(snapshot().downloaded + snapshot().uploaded)} testID="traffic-session" />
            <Row label={t("mobile.overview.download")} value={off() ? "—" : formatBytes(snapshot().downloaded)} testID="downloaded" />
            <Row label={t("mobile.overview.upload")} value={off() ? "—" : formatBytes(snapshot().uploaded)} testID="uploaded" />
            <Row label={t("mobile.overview.activeTcp")} value={tunnel.on() ? String(activeTcp()) : "—"} testID="active-tcp" />
          </Section>
          <Section>
            <Row first label={t("mobile.overview.today")} value={formatBytes(sums().today)} testID="traffic-today" />
            <Row label={t("mobile.overview.month")} value={formatBytes(sums().month)} testID="traffic-month" />
          </Section>
        </View>
      </View>
    </Page>
  );
}

/** The live card: every part of it follows the appearance: its text, the waveform, the switch and the range control. */
function LiveCard(props: { now: () => number; range: Signal<Range>; width: number }) {
  const sub = computed(() => (tunnel.failed() ? "" : elapsedText(props.now)));
  // Read through a memo of this card's own, like the lines above: the card can be mounted while a change of the
  // snapshot is still being applied, and a module-level memo that nothing watched yet is then brought up to date by
  // the first thing that reads it. A memo's computation may do that; a binding (an effect) must not.
  const status = computed(() => tunnel.label());
  const big = computed(() => (tunnel.on() ? rateParts(rates().down, measuredRates().downUnit) : { n: "—", u: "" }));
  // Under ~350pt the rate and its two captions no longer share a line: the captions go under it, side by side.
  const stacked = () => props.width < 350;
  const bigSize = () => (!tunnel.on() ? 34 : props.width < 300 ? 42 : 48);
  // The waveform keeps about the card's proportion, from a phone in split view to an iPad's column.
  const waveHeight = () => Math.round(Math.min(184, Math.max(128, props.width * 0.34)));
  const ink = liveInk;
  return (
    <Card testID="live-card" fill={() => palette().live} style={{ paddingTop: SPACE.card, paddingBottom: SPACE.card }}>
      <View class="flex-row items-center" style={{ ...INSET, gap: SPACE.control }}>
        <DingoMark size={34} testID="live-mark" />
        <View class="flex-1 min-w-0" accessibilityLiveRegion="polite">
          <View class="flex-row items-center" style={{ gap: SPACE.compact }}>
            <StatusLight size={8} />
            <Text testID="status-title" role="header" class={`${TYPE.headline} font-semibold`} style={{ color: tunnel.failed() ? ink().failed : ink().ink }}>
              {status()}
            </Text>
          </View>
          <Text
            testID="status-detail"
            accessibilityLabel={elapsed(props.now) !== null ? t("overview.connectedFor", { time: speakElapsed(elapsed(props.now)!) }) : undefined}
            class={`${TYPE.caption} font-mono mt-0.5 min-h-[17px]`}
            style={{ color: ink().muted, fontVariant: ["tabular-nums"] }}
          >
            {sub()}
          </Text>
        </View>
        <ConnectSwitch large surface={isDark() ? "glass" : "paper"} />
      </View>

      <View
        testID="live-rates"
        class={stacked() ? undefined : "flex-row items-end"}
        style={{ ...INSET, paddingTop: SPACE.card, gap: stacked() ? SPACE.compact : SPACE.control }}
      >
        <View class={stacked() ? "gap-0.5" : "flex-1 min-w-0 gap-0.5"}>
          <Direction icon={Lucide.ArrowDown} label={t("mobile.overview.download")} />
          <View
            testID="rate-down"
            class="flex-row items-baseline gap-1.5"
            accessible
            accessibilityLabel={t("overview.downloadRate", { value: tunnel.on() ? `${big().n} ${big().u}` : t("overview.none") })}
          >
            <Text
              class="font-semibold"
              maxFontSizeMultiplier={1.4}
              style={{ fontSize: bigSize(), color: tunnel.on() ? ink().rate : ink().rateOff, fontVariant: ["tabular-nums"], letterSpacing: tunnel.on() ? -1.4 : -0.3 }}
            >
              {big().n}
            </Text>
            <If when={big().u}>
              <Text class={`${TYPE.headline} font-medium`} style={{ color: ink().unit }}>
                {big().u}
              </Text>
            </If>
          </View>
        </View>
        <View class={stacked() ? "flex-row justify-between" : "items-end gap-1 pb-1.5"} style={stacked() ? { gap: SPACE.control } : undefined}>
          <Cap testID="rate-up" icon={Lucide.ArrowUp} label={t("mobile.overview.upload")} value={tunnel.on() ? formatRate(rates().up, measuredRates().upUnit) : "—"} color={ink().up} fixed={!stacked()} />
          <Cap testID="rate-peak" label={t("mobile.overview.peak")} value={rates().peak > 0 && tunnel.on() ? formatRate(rates().peak) : "—"} color={ink().peak} fixed={!stacked()} />
        </View>
      </View>

      <View testID="live-wave" style={{ marginTop: SPACE.control, height: waveHeight() }}>
        <Wave range={props.range} now={props.now} light={() => !isDark()} />
      </View>

      <View style={{ ...INSET, paddingTop: SPACE.control }}>
        <Segmented
          testID="wave-range"
          label={t("overview.timeRange")}
          surface={isDark() ? "glass" : "paper"}
          options={RANGES}
          value={props.range()}
          onChange={(next) => props.range.set(next)}
        />
      </View>
    </Card>
  );
}

/** A caption of the live card with the arrow of its direction, drawn: the arrow is decoration, the word says it. */
function Direction(props: { icon?: string; label: string }) {
  return (
    <View class="flex-row items-center" style={{ gap: SPACE.compact }}>
      <If when={props.icon}>{(icon) => <Icon icon={icon()} size={13} strokeWidth={2.4} color={() => liveInk().muted} />}</If>
      <Text class={TYPE.caption} style={{ color: liveInk().muted }}>
        {props.label}
      </Text>
    </View>
  );
}

/** A caption and its figure. `fixed`: the figure keeps its width, so stacked captions line up as the digits change. */
function Cap(props: { testID: string; icon?: string; label: string; value: string; color: string; fixed: boolean }) {
  return (
    <View class="flex-row items-center" style={{ gap: SPACE.compact }} accessible accessibilityLabel={`${props.label} ${props.value}`}>
      <Direction icon={props.icon} label={props.label} />
      <Text testID={props.testID} class={`${TYPE.caption} font-semibold text-right`} style={{ color: props.color, fontVariant: ["tabular-nums"], minWidth: props.fixed ? 78 : undefined }}>
        {props.value}
      </Text>
    </View>
  );
}
