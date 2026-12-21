// A switch: `nsh/base`'s `Switch` (a press, Space and Return, the switch role and its value for screen readers) with the
// system's look, in the brand's ember when on. Its press area reaches the finger's least size on a phone.

import { Switch as Base } from "nsh/base";
import type { SwitchProps as BaseProps } from "nsh/base";
import { MOTION } from "../motion";
import { TRACK_PADDING } from "../tokens";
import { isMobile, RING, slop, WELL, type Surface } from "./base";

export interface SwitchProps {
  checked: boolean;
  /** The user asks for `checked`; the page owns the value and passes it back. */
  onChange: (checked: boolean) => void;
  /** What it turns on: screen readers read it. */
  label: string;
  testID?: string;
  /** Says what pressing does ("Disconnect"), for screen readers. */
  hint?: string | null;
  /** `large` is the phone's (51 by 31), `regular` the desktop's (40 by 24); a desktop's big one (the connect switch) asks for `large`. */
  size?: "regular" | "large";
  /** Refuses presses and dims. */
  disabled?: boolean;
  /** Its action is under way: the track is soft and presses are refused. (`nsh/base`'s `Switch` has no busy state for screen readers.) */
  loading?: boolean;
  /** Its action is under way but a press still counts (the connect switch cancels while connecting): only the track is soft. */
  pending?: boolean;
  /** Where it sits: off, the track is that surface's well (`card`'s own is the switch track). */
  surface?: Surface;
  class?: string;
  ref?: BaseProps["ref"];
}

// Whole classes, as the scanner reads them: the track and thumb of each size, and where the thumb stops.
const TRACK = { large: "w-[51px] h-[31px]", regular: "w-[40px] h-[24px]" } as const;
const THUMB = { large: "h-[27px] w-[27px] checked:translate-x-[20px]", regular: "h-[20px] w-[20px] checked:translate-x-[16px]" } as const;
const HEIGHT = { large: 31, regular: 24 } as const;

export function Switch(props: SwitchProps) {
  const size = () => props.size ?? (isMobile() ? "large" : "regular");
  const off = () => (props.surface && props.surface !== "card" ? WELL[props.surface] : "bg-track");
  const track = () =>
    `${TRACK[size()]} rounded-full flex-row items-center ${MOTION.colors} ${props.loading || props.pending ? "bg-brand/60" : off()} checked:bg-brand disabled:opacity-50 ${RING} ${props.class ?? ""}`;
  return (
    <Base
      ref={props.ref}
      testID={props.testID}
      accessibilityLabel={props.label}
      accessibilityHint={props.hint}
      checked={props.checked}
      disabled={props.disabled}
      hitSlop={slop(HEIGHT[size()])}
      onChange={(e) => {
        if (!props.loading) props.onChange(e.checked);
      }}
      trackClass={track()}
      trackStyle={{ padding: TRACK_PADDING }}
      thumbClass={`rounded-full bg-white shadow-md ${MOTION.transform} ${THUMB[size()]}`}
    />
  );
}
