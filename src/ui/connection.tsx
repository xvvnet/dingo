// The connection as the window shows it: state, elapsed time, the switch and its status light.

import { computed, effect, signal, View } from "nsh";
import { Switch } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, snapshot, toggle } from "../client";
import { formatDuration, stateText } from "../format";
import { MOTION } from "./motion";

export const tunnel = {
  state: computed(() => snapshot().state),
  on: computed(() => snapshot().state === "connected"),
  connecting: computed(() => snapshot().state === "connecting"),
  moving: computed(() => snapshot().state === "connecting" || snapshot().state === "disconnecting"),
  failed: computed(() => !!snapshot().error && (snapshot().state === "error" || snapshot().state === "disconnected")),
  label: computed(() => stateText(snapshot().state)),
};

/** Wall-clock time that ticks once a second while the tunnel is up, for the component that calls it (reactive). */
export function useClock(): () => number {
  const clock = signal(Date.now());
  effect(() => {
    if (!tunnel.on()) return;
    const timer = setInterval(() => clock.set(Date.now()), 1000);
    return () => clearInterval(timer);
  });
  return clock;
}

/** Milliseconds since the tunnel came up, or null (reactive). */
export function elapsed(now: () => number): number | null {
  const since = snapshot().connectedAt;
  return tunnel.on() && since ? Math.max(0, now() - since) : null;
}

export function elapsedText(now: () => number): string {
  const ms = elapsed(now);
  return ms === null ? "" : formatDuration(ms);
}

/** The status light: green when up, amber while moving, red after a failure, grey when off. */
export function StatusLight(props: { size?: number }) {
  const size = props.size ?? 7;
  // A memo of its own: the light can be mounted while a change of the snapshot is still being applied, and a memo
  // that nothing watched yet is then brought up to date by whoever reads it first. In a computation that is routine;
  // read straight from the class binding (an effect) it is a write from inside a run.
  const look = computed(() => {
    const color = tunnel.failed() ? "bg-[#FF453A]" : tunnel.on() ? "bg-[#3BD671]" : tunnel.moving() ? "bg-[#FFC25E]" : "bg-[#6b6b72]";
    return `rounded-full ${color} ${tunnel.moving() ? MOTION.pulse : ""}`;
  });
  return (
    <View
      accessibilityElementsHidden
      class={look()}
      style={{ width: size, height: size }}
    />
  );
}

/**
 * The connect switch. On while connected or connecting: pressing it while connecting cancels.
 * It refuses presses while disconnecting, or while another action (sync, logout) runs.
 */
export function ConnectSwitch(props: { large?: boolean; surface?: "glass" | "paper" }) {
  const checked = computed(() => tunnel.on() || tunnel.connecting());
  const locked = computed(() => tunnel.state() === "disconnecting" || (busy() && !tunnel.connecting()));
  const hint = computed(() => (tunnel.on() ? t("connect.disconnect") : tunnel.connecting() ? t("connect.cancel") : tunnel.state() === "disconnecting" ? "" : t("connect.connect")));
  const large = props.large === true;
  const off = props.surface === "paper" ? "bg-[rgba(120,120,128,0.24)]" : "bg-white/15";
  const track = computed(() =>
    [
      large ? "w-[50px] h-[30px]" : "w-[40px] h-[24px]",
      "rounded-full p-[2px] flex-row items-center",
      MOTION.colors,
      tunnel.moving() ? "bg-[#FF8A3D]/60" : off,
      "checked:bg-[#FF5A36] disabled:opacity-60 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/60",
    ].join(" "));
  const thumb = large
    ? `h-[26px] w-[28px] rounded-full bg-white shadow-md ${MOTION.transform} checked:translate-x-[18px]`
    : `h-[20px] w-[22px] rounded-full bg-white shadow-md ${MOTION.transform} checked:translate-x-[14px]`;
  return (
    <Switch
      testID="connect-toggle"
      accessibilityLabel={t("connect.label")}
      accessibilityHint={hint() || null}
      checked={checked()}
      disabled={locked()}
      hitSlop={6}
      onChange={() => void toggle()}
      trackClass={track()}
      thumbClass={thumb}
    />
  );
}
