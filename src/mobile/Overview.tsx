// 概览 on a phone: the live card (state, switch, download rate, the waveform and its range) on the desktop's
// dark glass, then the traffic of this session, today and this month on the system's grouped cards.

import { computed, effect, signal, Text, View, type Signal } from "nsh";
import { t } from "nsh/i18n";
import { dismissError, refresh, snapshot } from "../client";
import { formatBytes } from "../format";
import { activeTcp, hourly, rates, totals } from "../telemetry";
import { ConnectSwitch, elapsed, elapsedText, StatusLight, tunnel, useClock } from "../ui/connection";
import { formatRate, rateParts, speakElapsed } from "../ui/format";
import { DingoMark } from "../ui/glyphs";
import { RANGES, Wave, type Range } from "../ui/Wave";
import { Banner, Page, Row, Section, Segmented } from "./parts";
import { COLD, GLASS, palette, wide } from "./theme";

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

  const pull = () => {
    pulling.set(true);
    void refresh().finally(() => pulling.set(false));
  };

  return (
    <Page testID="mobile-overview" maxWidth={wide() ? 980 : undefined} onRefresh={pull} refreshing={pulling()}>
      <If when={tunnel.failed() ? snapshot().error : null}>
        {(m) => <Banner testID="overview-error" message={m()} dismissLabel={t("mobile.overview.dismiss")} onDismiss={dismissError} />}
      </If>
      <View class={wide() ? "flex-row gap-6 items-start" : "gap-6"}>
        <View class={wide() ? "flex-[3]" : ""}>
          <LiveCard now={now} range={range} />
        </View>
        <View class={wide() ? "flex-[2] gap-6" : "gap-6"}>
          <Section title={t("mobile.overview.traffic")} testID="overview-traffic">
            <Row first label={t("mobile.overview.session")} value={off() ? "—" : formatBytes(snapshot().downloaded + snapshot().uploaded)} testID="traffic-session" />
            <Row first={false} label={`↓ ${t("mobile.overview.download")}`} value={off() ? "—" : formatBytes(snapshot().downloaded)} testID="downloaded" />
            <Row first={false} label={`↑ ${t("mobile.overview.upload")}`} value={off() ? "—" : formatBytes(snapshot().uploaded)} testID="uploaded" />
            <Row first={false} label={t("mobile.overview.activeTcp")} value={tunnel.on() ? String(activeTcp()) : "—"} testID="active-tcp" />
          </Section>
          <Section>
            <Row first label={t("mobile.overview.today")} value={formatBytes(sums().today)} testID="traffic-today" />
            <Row first={false} label={t("mobile.overview.month")} value={formatBytes(sums().month)} testID="traffic-month" />
          </Section>
        </View>
      </View>
    </Page>
  );
}

/** The live card: always on the dark glass, so the waveform's ember and cold blue read as on the desktop. */
function LiveCard(props: { now: () => number; range: Signal<Range> }) {
  const sub = computed(() => (tunnel.failed() ? "" : elapsedText(props.now)));
  const big = computed(() => (tunnel.on() ? rateParts(rates().down) : { n: "—", u: "" }));
  return (
    <View testID="live-card" class="rounded-[18px] overflow-hidden pt-4 pb-4" style={{ backgroundColor: palette().live }}>
      <View class="flex-row items-center gap-3 px-4">
        <DingoMark size={34} />
        <View class="flex-1 min-w-0" accessibilityLiveRegion="polite">
          <View class="flex-row items-center gap-2">
            <StatusLight size={8} />
            <Text testID="status-title" role="header" class="text-[17px] font-semibold" style={{ color: tunnel.failed() ? "#FF6B5E" : GLASS.ink }}>
              {tunnel.label()}
            </Text>
          </View>
          <Text
            testID="status-detail"
            accessibilityLabel={elapsed(props.now) !== null ? t("overview.connectedFor", { time: speakElapsed(elapsed(props.now)!) }) : undefined}
            class="text-[13px] font-mono mt-0.5 min-h-[17px]"
            style={{ color: GLASS.muted, fontVariant: ["tabular-nums"] }}
          >
            {sub()}
          </Text>
        </View>
        <ConnectSwitch large />
      </View>

      <View class="flex-row items-end gap-3 px-4 pt-5">
        <View class="flex-1 gap-0.5">
          <Text class="text-[13px]" style={{ color: GLASS.muted }}>{`↓ ${t("mobile.overview.download")}`}</Text>
          <View
            testID="rate-down"
            class="flex-row items-baseline gap-1.5"
            accessible
            accessibilityLabel={t("overview.downloadRate", { value: tunnel.on() ? formatRate(rates().down) : t("overview.none") })}
          >
            <Text
              class="font-semibold"
              maxFontSizeMultiplier={1.4}
              style={{ fontSize: tunnel.on() ? 48 : 34, color: tunnel.on() ? "#FFE9DC" : "rgba(255,255,255,0.35)", fontVariant: ["tabular-nums"], letterSpacing: tunnel.on() ? -1.4 : -0.3 }}
            >
              {big().n}
            </Text>
            <If when={big().u}>
              <Text class="text-[17px] font-medium" style={{ color: "rgba(255,255,255,0.6)" }}>
                {big().u}
              </Text>
            </If>
          </View>
        </View>
        <View class="items-end gap-1 pb-1.5">
          <Cap testID="rate-up" label={`↑ ${t("mobile.overview.upload")}`} value={tunnel.on() ? formatRate(rates().up) : "—"} color={COLD} />
          <Cap testID="rate-peak" label={t("mobile.overview.peak")} value={rates().peak > 0 && tunnel.on() ? formatRate(rates().peak) : "—"} color="rgba(255,255,255,0.88)" />
        </View>
      </View>

      <View class="mt-3" style={{ height: 168 }}>
        <Wave range={props.range} now={props.now} />
      </View>

      <View class="px-4 pt-3">
        <Segmented
          dark
          testID="wave-range"
          label={t("overview.timeRange")}
          options={RANGES.map((r) => ({ id: r.id, label: r.label }))}
          value={props.range()}
          onChange={(next) => props.range.set(next)}
        />
      </View>
    </View>
  );
}

function Cap(props: { testID: string; label: string; value: string; color: string }) {
  return (
    <View class="flex-row items-center gap-2" accessible accessibilityLabel={`${props.label} ${props.value}`}>
      <Text class="text-[13px]" style={{ color: GLASS.muted }}>
        {props.label}
      </Text>
      <Text testID={props.testID} class="text-[13px] font-semibold text-right" style={{ color: props.color, fontVariant: ["tabular-nums"], minWidth: 78 }}>
        {props.value}
      </Text>
    </View>
  );
}
