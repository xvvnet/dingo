// 概览: the connection and its switch, the live download rate, the waveform and the session's totals.

import { computed, signal, Text, View } from "nsh";
import { Tab, Tabs } from "nsh/base";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { formatBytes } from "../format";
import { activeTcp, measuredRates, rates } from "../telemetry";
import { ConnectSwitch, elapsed, elapsedText, StatusLight, tunnel, useClock } from "./connection";
import { formatRate, rateParts, speakElapsed } from "./format";
import { DingoMark } from "./glyphs";
import { RANGES, Wave, type Range } from "./Wave";
import { GLASS } from "./theme";

export function Overview() {
  const now = useClock();
  const range = signal<Range>("1m");
  const off = computed(() => snapshot().state === "disconnected" || snapshot().state === "error");

  const sub = computed(() => {
    if (tunnel.failed()) return snapshot().error ?? "";
    return elapsedText(now);
  });

  const big = computed(() => {
    if (tunnel.on()) return rateParts(rates().down, measuredRates().downUnit);
    // The status above already names the state; with no rate there is only the same placeholder the other figures use.
    return { n: "—", u: "" };
  });

  return (
    <View class="flex-1 pb-5">
      <View class="flex-row items-center gap-3 px-[18px] pt-0.5">
        <DingoMark size={30} />
        <View class="flex-1 min-w-0" accessibilityLiveRegion="polite">
          <View class="flex-row items-center gap-[7px]">
            <StatusLight />
            <Text testID="status-title" role="header" class={`text-[15px] font-semibold ${tunnel.failed() ? "text-[#FF6B5E]" : "text-white/90"}`}>
              {tunnel.label()}
            </Text>
          </View>
          <Text
            testID="status-detail"
            accessibilityLabel={elapsed(now) !== null ? t("overview.connectedFor", { time: speakElapsed(elapsed(now)!) }) : undefined}
            class={`text-[11.5px] mt-px min-h-[16px] line-clamp-2 ${tunnel.failed() ? "text-[#FF8A80]" : "font-mono text-[rgba(235,235,245,0.56)]"}`}
            style={{ fontVariant: ["tabular-nums"] }}
          >
            {sub()}
          </Text>
        </View>
        <ConnectSwitch large />
      </View>

      <View class="flex-row items-end gap-3 px-[18px] pt-4">
        <View class="gap-0.5">
          <Text class="text-[11px] text-[rgba(235,235,245,0.5)]">{`↓ ${t("overview.download")}`}</Text>
          <View testID="rate-down" class="flex-row items-baseline gap-1.5 min-h-[52px]" accessible accessibilityLabel={t("overview.downloadRate", { value: tunnel.on() ? `${big().n} ${big().u}` : t("overview.none") })}>
            <Text
              class={tunnel.on() ? "text-[46px] font-semibold text-[#FFE9DC]" : "text-[30px] font-semibold text-white/35"}
              style={{ fontVariant: ["tabular-nums"], letterSpacing: tunnel.on() ? -1.6 : -0.3, lineHeight: tunnel.on() ? 50 : 40 }}
            >
              {big().n}
            </Text>
            <If when={big().u}>
              <Text class="text-[15px] font-medium text-white/60">{big().u}</Text>
            </If>
          </View>
        </View>
        <View class="flex-1 items-end gap-[3px] pb-[5px]">
          <Cap testID="rate-up" arrow="↑" label={t("overview.upload")} value={tunnel.on() ? formatRate(rates().up, measuredRates().upUnit) : "—"} color="#8FDCFF" />
          <Cap testID="rate-peak" label={t("overview.peak")} value={rates().peak > 0 && !off() ? formatRate(rates().peak) : "—"} color="rgba(255,255,255,0.88)" />
        </View>
      </View>

      <View class="flex-1 mt-2.5">
        <Wave range={range} now={now} />
      </View>

      <View class="flex-row items-center px-[18px] pt-2.5">
        <Tabs
          testID="wave-range"
          accessibilityLabel={t("overview.timeRange")}
          orientation="horizontal"
          class="flex-row p-[2px] rounded-lg bg-white/[0.07] border border-white/[0.08]"
          indicatorClass="inset-y-[2px] rounded-md bg-white/[0.16] shadow-sm"
        >
          <Each of={RANGES}>
            {(r) => (
              <Tab testID={`range-${r().id}`} selected={range() === r().id} onPress={() => range.set(r().id)} class="px-2.5 py-[3px] rounded-md">
                <Text class={`text-[11px] ${range() === r().id ? "text-white" : "text-white/60"}`}>{r().label}</Text>
              </Tab>
            )}
          </Each>
        </Tabs>
      </View>

      <View class="flex-row mx-[18px] mt-4 border-t border-white/10">
        <Stat testID="downloaded" label={t("overview.sessionDown")} bytes={off() ? null : snapshot().downloaded} first />
        <Stat testID="uploaded" label={t("overview.sessionUp")} bytes={off() ? null : snapshot().uploaded} />
        <View class="flex-1 pt-3 pl-3.5 border-l border-white/[0.08]" accessible accessibilityLabel={`${t("overview.activeTcp")} ${tunnel.on() ? activeTcp() : t("overview.none")}`}>
          <Text class="text-[11px] text-[rgba(235,235,245,0.5)] line-clamp-1">{t("overview.activeTcp")}</Text>
          <Text testID="active-tcp" class="text-[16px] font-semibold text-white/90 mt-[3px]" style={{ fontVariant: ["tabular-nums"] }}>
            {tunnel.on() ? String(activeTcp()) : "—"}
          </Text>
        </View>
      </View>
    </View>
  );
}

function Cap(props: { testID: string; arrow?: string; label: string; value: string; color: string }) {
  return (
    <View class="flex-row items-center gap-2" accessible accessibilityLabel={`${props.label} ${props.value}`}>
      <Text class="text-[12px]" style={{ color: GLASS.muted }}>
        {props.arrow ? `${props.arrow} ${props.label}` : props.label}
      </Text>
      <Text testID={props.testID} class="text-[12px] font-semibold min-w-[74px] text-right" style={{ color: props.color, fontVariant: ["tabular-nums"] }}>
        {props.value}
      </Text>
    </View>
  );
}

function Stat(props: { testID: string; label: string; bytes: number | null; first?: boolean }) {
  const parts = () => {
    if (props.bytes === null) return { n: "—", u: "" };
    const [n, u] = formatBytes(props.bytes).split(" ");
    return { n, u: u ?? "" };
  };
  return (
    <View
      testID={props.testID}
      class={props.first ? "flex-1 pt-3" : "flex-1 pt-3 pl-3.5 border-l border-white/[0.08]"}
      accessible
      accessibilityLabel={`${props.label} ${props.bytes === null ? t("overview.none") : formatBytes(props.bytes)}`}
    >
      <Text class="text-[11px] text-[rgba(235,235,245,0.5)] line-clamp-1">{props.label}</Text>
      <Text class="text-[16px] font-semibold text-white/90 mt-[3px]" style={{ fontVariant: ["tabular-nums"] }}>
        {parts().n}
        <Text class="text-[11px] font-medium text-[rgba(235,235,245,0.5)]">{parts().u ? ` ${parts().u}` : ""}</Text>
      </Text>
    </View>
  );
}
