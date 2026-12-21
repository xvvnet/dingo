// 概览: the connection and its switch, the live download rate, the waveform and the session's totals.

import { computed, signal, Text, View } from "nsh";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { formatBytes } from "../format";
import { activeTcp, rates } from "../telemetry";
import { ConnectSwitch, elapsed, elapsedText, StatusLight, tunnel, useClock } from "./connection";
import { formatRate, rateParts, speakElapsed } from "./format";
import { Segmented } from "./controls/Segmented";
import { DingoMark } from "./glyphs";
import { Icon, Lucide } from "./icons/Icon";
import { FONT_SIZE, glass, isDark, LEADING, SPACE } from "./tokens";
import { RANGES, Wave, type Range } from "./Wave";

export function Overview() {
  const now = useClock();
  const range = signal<Range>("1m");
  const off = computed(() => snapshot().state === "disconnected" || snapshot().state === "error");

  const sub = computed(() => {
    if (tunnel.failed()) return snapshot().error ?? "";
    return elapsedText(now);
  });

  const big = computed(() => {
    if (tunnel.on()) return rateParts(rates().down);
    // The status above already names the state; with no rate there is only the same placeholder the other figures use.
    return { n: "—", u: "" };
  });

  return (
    <View class="flex-1 pb-5">
      <View class="flex-row items-center pt-0.5" style={{ gap: SPACE.control, paddingLeft: SPACE.page, paddingRight: SPACE.page }}>
        <DingoMark size={30} />
        <View class="flex-1 min-w-0" accessibilityLiveRegion="polite">
          <View class="flex-row items-center gap-2">
            <StatusLight />
            <Text testID="status-title" role="header" style={{ fontSize: FONT_SIZE.value }} class={`font-semibold ${tunnel.failed() ? "text-live-failed" : "text-glass-ink"}`}>
              {tunnel.label()}
            </Text>
          </View>
          <Text
            testID="status-detail"
            accessibilityLabel={elapsed(now) !== null ? t("overview.connectedFor", { time: speakElapsed(elapsed(now)!) }) : undefined}
            class={`mt-px min-h-[16px] line-clamp-2 ${tunnel.failed() ? "text-live-failed" : "font-mono text-glass-muted"}`}
            style={{ fontSize: FONT_SIZE.footnote, fontVariant: ["tabular-nums"] }}
          >
            {sub()}
          </Text>
        </View>
        <ConnectSwitch large />
      </View>

      <View class="flex-row items-end pt-4" style={{ gap: SPACE.control, paddingLeft: SPACE.page, paddingRight: SPACE.page }}>
        <View class="gap-0.5">
          <View class="flex-row items-center gap-1">
            <Icon icon={Lucide.ArrowDown} size={11} strokeWidth={2.4} color={() => glass().muted} />
            <Text style={{ fontSize: FONT_SIZE.micro }} class="text-glass-muted">{t("overview.download")}</Text>
          </View>
          <View testID="rate-down" class="flex-row items-baseline gap-1.5 min-h-[52px]" accessible accessibilityLabel={t("overview.downloadRate", { value: tunnel.on() ? formatRate(rates().down) : t("overview.none") })}>
            <Text
              class={tunnel.on() ? "font-semibold text-live-rate" : "font-semibold text-live-rate-off"}
              style={{
                fontSize: tunnel.on() ? FONT_SIZE.liveRate : FONT_SIZE.idleRate,
                fontVariant: ["tabular-nums"],
                letterSpacing: tunnel.on() ? -1.6 : -0.3,
                lineHeight: tunnel.on() ? LEADING.liveRate : LEADING.idleRate,
              }}
            >
              {big().n}
            </Text>
            <If when={big().u}>
              <Text style={{ fontSize: FONT_SIZE.value }} class="font-medium text-live-unit">{big().u}</Text>
            </If>
          </View>
        </View>
        <View class="flex-1 items-end gap-1 pb-1">
          <Cap testID="rate-up" icon={Lucide.ArrowUp} label={t("overview.upload")} value={tunnel.on() ? formatRate(rates().up) : "—"} color="info" />
          <Cap testID="rate-peak" label={t("overview.peak")} value={rates().peak > 0 && !off() ? formatRate(rates().peak) : "—"} color="live-peak" />
        </View>
      </View>

      <View class="flex-1 mt-2.5">
        <Wave range={range} now={now} light={() => !isDark()} />
      </View>

      {/* Stretch the equal-width segments across the chart so longer labels like “5 分钟” fit. */}
      <View class="pt-2.5" style={{ paddingLeft: SPACE.page, paddingRight: SPACE.page }}>
        <Segmented
          testID="wave-range"
          label={t("overview.timeRange")}
          surface="glass"
          options={RANGES}
          value={range()}
          onChange={(next) => range.set(next)}
        />
      </View>

      <View class="flex-row mt-4 border-t border-glass-line" style={{ marginLeft: SPACE.page, marginRight: SPACE.page }}>
        <Stat testID="downloaded" label={t("overview.sessionDown")} bytes={off() ? null : snapshot().downloaded} first />
        <Stat testID="uploaded" label={t("overview.sessionUp")} bytes={off() ? null : snapshot().uploaded} />
        <View class="flex-1 pt-3 pl-3.5 border-l border-glass-line" accessible accessibilityLabel={`${t("overview.activeTcp")} ${tunnel.on() ? activeTcp() : t("overview.none")}`}>
          <Text style={{ fontSize: FONT_SIZE.micro }} class="text-glass-muted line-clamp-1">{t("overview.activeTcp")}</Text>
          <Text testID="active-tcp" class="font-semibold text-glass-ink mt-1" style={{ fontSize: FONT_SIZE.body, fontVariant: ["tabular-nums"] }}>
            {tunnel.on() ? String(activeTcp()) : "—"}
          </Text>
        </View>
      </View>
    </View>
  );
}

/**
 * `color` is the token of the figure's ink in the appearance shown: the cold blue of the upload is `info` (the same hue as
 * the chart's upload line, deep enough in the light to read over any ground the glass has), the peak is `live-peak`.
 */
function Cap(props: { testID: string; icon?: string; label: string; value: string; color: "info" | "live-peak" }) {
  return (
    <View class="flex-row items-center gap-2" accessible accessibilityLabel={`${props.label} ${props.value}`}>
      <View class="flex-row items-center gap-1">
        <If when={props.icon}>{(icon) => <Icon icon={icon()} size={11} strokeWidth={2.4} color={() => glass().muted} />}</If>
        <Text style={{ fontSize: FONT_SIZE.footnote }} class="text-glass-muted">{props.label}</Text>
      </View>
      <Text testID={props.testID} class={`font-semibold min-w-[74px] text-right ${props.color === "info" ? "text-info" : "text-live-peak"}`} style={{ fontSize: FONT_SIZE.footnote, fontVariant: ["tabular-nums"] }}>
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
      class={props.first ? "flex-1 pt-3" : "flex-1 pt-3 pl-3.5 border-l border-glass-line"}
      accessible
      accessibilityLabel={`${props.label} ${props.bytes === null ? t("overview.none") : formatBytes(props.bytes)}`}
    >
      <Text style={{ fontSize: FONT_SIZE.micro }} class="text-glass-muted line-clamp-1">{props.label}</Text>
      <Text class="font-semibold text-glass-ink mt-1" style={{ fontSize: FONT_SIZE.body, fontVariant: ["tabular-nums"] }}>
        {parts().n}
        <Text style={{ fontSize: FONT_SIZE.micro }} class="font-medium text-glass-muted">{parts().u ? ` ${parts().u}` : ""}</Text>
      </Text>
    </View>
  );
}
