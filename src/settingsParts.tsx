// Small building blocks of the Settings page: glass groups of compact rows, pill buttons.

import { Text, View } from "nsh";
import type { JSX } from "nsh";
import { Button } from "nsh/base";

/** One rounded glass group of rows, divided by hairlines. */
export function Group(props: { children: JSX.Element; testID?: string }) {
  return (
    <View testID={props.testID} class="rounded-[11px] border border-white/10 bg-white/[0.07] overflow-hidden">
      {props.children}
    </View>
  );
}

/** A row: a label at the left, then an optional value in muted figures and a control. */
export function Row(props: { label: string; value?: string | null; first?: boolean; tall?: boolean; children?: JSX.Element; testID?: string }) {
  return (
    <View
      testID={props.testID}
      class={`flex-row items-center gap-2.5 px-3 ${props.tall ? "min-h-[56px]" : "min-h-[42px]"} ${props.first === false ? "border-t border-white/10" : ""}`}
    >
      <Text class="flex-1 min-w-0 text-[13px] text-white/90 line-clamp-1">{props.label}</Text>
      <If when={props.value}>
        <Text class="text-[12px] font-mono text-[rgba(235,235,245,0.56)] line-clamp-1" style={{ fontVariant: ["tabular-nums"] }}>
          {props.value}
        </Text>
      </If>
      {props.children}
    </View>
  );
}

/** A compact pill button: `accent` is the ember one. */
export function Pill(props: { label: string; onPress: () => void; testID: string; disabled?: boolean; busy?: boolean; accent?: boolean; accessibilityLabel?: string }) {
  return (
    <Button
      testID={props.testID}
      accessibilityLabel={props.accessibilityLabel ?? props.label}
      onPress={props.onPress}
      disabled={props.disabled}
      busy={props.busy}
      class={`h-[22px] px-3 shrink-0 rounded-full items-center justify-center shadow-sm ${
        props.accent ? "bg-[#FF5A36]" : "bg-white/[0.16] border border-white/10"
      } hover:opacity-90 active:opacity-80 disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/60`}
    >
      <Text class="text-[12px] text-white">{props.label}</Text>
    </Button>
  );
}
