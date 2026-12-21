// The connection as the window shows it: state, elapsed time, the switch and its status light.

import { computed, effect, signal, View } from "nsh";
import { t } from "nsh/i18n";
import { busy, snapshot, toggle } from "../client";
import { formatDuration, stateText } from "../format";
import { Switch } from "./controls/Switch";
import { MOTION } from "./motion";
import { colors, status, STATUS, value } from "./tokens";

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

/**
 * The status light: green when up, amber while moving, red after a failure, grey when off. Its colors are the theme's
 * status tokens of the appearance shown; `paper` is the flow page's, which is light paper whatever the appearance, so it
 * takes the light appearance's.
 */
export function StatusLight(props: { size?: number; paper?: boolean }) {
  const size = props.size ?? 7;
  // A memo of its own: the light can be mounted while a change of the snapshot is still being applied, and a memo
  // that nothing watched yet is then brought up to date by whoever reads it first. In a computation that is routine;
  // read straight from the class binding (an effect) it is a write from inside a run.
  const kind = computed(() => (tunnel.failed() ? "danger" : tunnel.on() ? "success" : tunnel.moving() ? "warning" : "off"));
  const look = computed(() => `rounded-full ${tunnel.moving() ? MOTION.pulse : ""}`);
  const color = () => {
    const k = kind();
    if (props.paper) return k === "off" ? value("light", "faint") : STATUS[k].light;
    return k === "off" ? colors().faint : status()[k];
  };
  return <View accessibilityElementsHidden class={look()} style={{ width: size, height: size, backgroundColor: color() }} />;
}

/**
 * The connect switch (`Switch` of the controls, its large size on the overview). On while connected or connecting:
 * pressing it while connecting cancels. It refuses presses while disconnecting, or while another action (sync, logout) runs.
 */
export function ConnectSwitch(props: {
  large?: boolean;
  /** Kept for the pages that name the surface they sit on: the track's color is a token of the appearance, the same on each. */
  surface?: "glass" | "paper";
}) {
  const checked = computed(() => tunnel.on() || tunnel.connecting());
  const locked = computed(() => tunnel.state() === "disconnecting" || (busy() && !tunnel.connecting()));
  const hint = computed(() => (tunnel.on() ? t("connect.disconnect") : tunnel.connecting() ? t("connect.cancel") : tunnel.state() === "disconnecting" ? "" : t("connect.connect")));
  // The shared switch: ember when on, its track from the theme, a press area that reaches a finger's least size on a phone.
  // While connecting or disconnecting the track is soft, but a press still counts: it cancels the attempt.
  return (
    <Switch
      testID="connect-toggle"
      label={t("connect.label")}
      hint={hint() || null}
      checked={checked()}
      disabled={locked()}
      pending={tunnel.moving()}
      size={props.large ? "large" : "regular"}
      surface={props.surface ?? "glass"}
      onChange={() => void toggle()}
    />
  );
}
