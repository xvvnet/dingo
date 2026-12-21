// Buttons: the labelled `Button` (a page's one main action, a quieter one, a text link) and the `IconButton` (a glyph in a
// capsule). Both are `nsh/base`'s `Button` underneath, so presses, Space and Return, focus, the disabled and busy states and
// screen-reader roles are the native ones; what is added is the look, from the theme's tokens, on any surface.

import { Text, View, type JSX } from "nsh";
import { Button as Pressable } from "nsh/base";
import type { ButtonProps as PressableProps } from "nsh/base";
import { Icon } from "../icons/Icon";
import { MOTION } from "../motion";
import { colors, FONT_SIZE, RADIUS, SPACE, TOUCH } from "../tokens";
import { accentInk, dangerInk, inkOf, isMobile, LINE, RING, slop, touchMin, WELL, type Surface } from "./base";

/**
 * `primary` is the ember of a page's one main action; `secondary` a neutral capsule; `text` a link in the accent with
 * no capsule; `danger` a neutral capsule whose ink says it destroys.
 */
export type ButtonVariant = "primary" | "secondary" | "text" | "danger";

export interface ButtonProps {
  /** What it says; also what screen readers read, unless `accessibilityLabel` is given. */
  label: string;
  onPress: () => void;
  testID?: string;
  variant?: ButtonVariant;
  /** `regular` is the main size (50 high on a phone); `compact` a small capsule that still reaches the finger's least size. */
  size?: "regular" | "compact";
  /** Where it sits: its neutral fill and ink follow it (default `card`). */
  surface?: Surface;
  /** A Lucide icon before the label. */
  icon?: string;
  /** Refuses presses and dims. */
  disabled?: boolean;
  /** Its action is running: screen readers say it is busy, the label breathes (still under reduced motion), presses are refused. */
  loading?: boolean;
  accessibilityLabel?: string;
  accessibilityHint?: string;
  /** Layout the parent asks of it (`self-stretch`, `flex-1`, a margin), after its own classes. */
  class?: string;
  /** Keyboard focus: `ref.focus()`. */
  ref?: PressableProps["ref"];
}

interface Metrics {
  height: number;
  font: number;
  pad: number;
  icon: number;
}

function metrics(size: "regular" | "compact", variant: ButtonVariant): Metrics {
  if (isMobile()) {
    if (size === "regular") return { height: variant === "text" ? touchMin() : Math.max(TOUCH.button, touchMin()), font: FONT_SIZE.headline, pad: SPACE.card, icon: 20 };
    return { height: 32, font: FONT_SIZE.value, pad: SPACE.control, icon: 16 };
  }
  return size === "regular" ? { height: 32, font: FONT_SIZE.caption, pad: SPACE.control, icon: 16 } : { height: 24, font: FONT_SIZE.footnote, pad: SPACE.control, icon: 14 };
}

function look(variant: ButtonVariant, surface: Surface): string {
  switch (variant) {
    case "primary":
      return "bg-brand";
    case "secondary":
    case "danger":
      return `${WELL[surface]} border ${LINE[surface]}`;
    case "text":
      return "";
  }
}

function inkFor(variant: ButtonVariant, surface: Surface): string {
  switch (variant) {
    case "primary":
      return colors().onAccent;
    case "text":
      return accentInk();
    case "danger":
      return dangerInk();
    case "secondary":
      return inkOf(surface).ink;
  }
}

/** A button with a label (and an icon). Fills its parent's width in a column, its own width in a row. */
export function Button(props: ButtonProps) {
  const variant = () => props.variant ?? "primary";
  const surface = () => props.surface ?? "card";
  const m = () => metrics(props.size ?? "regular", variant());
  const ink = () => inkFor(variant(), surface());
  // A compact capsule is smaller than a finger: its press area reaches past it, up and down.
  const reach = () => slop(m().height);
  const text = variant() === "text";
  return (
    <Pressable
      ref={props.ref}
      testID={props.testID}
      accessibilityLabel={props.accessibilityLabel ?? props.label}
      accessibilityHint={props.accessibilityHint}
      disabled={props.disabled}
      busy={props.loading}
      hitSlop={{ top: reach(), bottom: reach() }}
      onPress={() => {
        if (!props.loading) props.onPress();
      }}
      class={`flex-row items-center justify-center ${look(variant(), surface())} hover:opacity-90 active:opacity-70 disabled:opacity-40 ${RING} ${props.class ?? ""}`}
      style={{
        minHeight: m().height,
        minWidth: touchMin(),
        paddingLeft: text ? SPACE.compact : m().pad,
        paddingRight: text ? SPACE.compact : m().pad,
        gap: SPACE.compact,
        borderRadius: text ? RADIUS.compact : RADIUS.pill,
      }}
    >
      <View class={`flex-row items-center justify-center ${props.loading ? MOTION.pulse : ""}`} style={{ gap: SPACE.compact }}>
        <If when={props.icon}>{(icon) => <Icon icon={icon()} size={m().icon} color={ink} />}</If>
        <Text class="font-semibold line-clamp-1 shrink" style={{ color: ink(), fontSize: m().font }}>
          {props.label}
        </Text>
      </View>
    </Pressable>
  );
}

export interface IconButtonProps {
  /** A Lucide icon (`Lucide.Settings`). */
  icon: string;
  /** What it does: screen readers read it and a desktop shows it as the tooltip. An icon has no text of its own, so it is required. */
  label: string;
  /** What the pointer shows when it is more than the name (the name may add the shortcut). */
  tooltip?: string;
  /** Read after the name, such as the keyboard shortcut. */
  accessibilityHint?: string;
  onPress: () => void;
  testID?: string;
  /** `filled` is a capsule on the surface's well, `plain` the glyph alone (default `filled`). */
  variant?: "filled" | "plain";
  surface?: Surface;
  /** Draws the glyph in the accent instead of the surface's ink. */
  accent?: boolean;
  disabled?: boolean;
  loading?: boolean;
  class?: string;
  ref?: PressableProps["ref"];
}

/** A round button with a glyph: 28 across on a desktop, as large as a finger needs (44, or 48 on Android) on a phone. */
export function IconButton(props: IconButtonProps) {
  const surface = () => props.surface ?? "card";
  const side = () => (isMobile() ? touchMin() : 28);
  const ink = () => (props.accent ? accentInk() : inkOf(surface()).ink);
  return (
    <Pressable
      ref={props.ref}
      testID={props.testID}
      accessibilityLabel={props.label}
      accessibilityHint={props.accessibilityHint}
      tooltip={props.tooltip ?? props.label}
      disabled={props.disabled}
      busy={props.loading}
      onPress={() => {
        if (!props.loading) props.onPress();
      }}
      class={`items-center justify-center shrink-0 ${props.variant === "plain" ? "" : `${WELL[surface()]} border ${LINE[surface()]}`} hover:opacity-80 active:opacity-60 disabled:opacity-40 ${RING} ${props.class ?? ""}`}
      style={{ width: side(), height: side(), borderRadius: RADIUS.pill }}
    >
      <Icon icon={props.icon} size={isMobile() ? 20 : 14} color={ink} strokeWidth={props.variant === "plain" ? 2 : 2.2} style={props.loading ? { opacity: 0.5 } : undefined} />
    </Pressable>
  );
}

/** A single keyboard stop for custom content such as a calendar grid or a removable filter. */
export function ContentButton(props: {
  testID: string;
  accessibilityLabel: string;
  onPress: () => void;
  children: JSX.Element;
  class: string;
  style?: PressableProps["style"];
  macos?: PressableProps["macos"];
  hitSlop?: PressableProps["hitSlop"];
}) {
  return (
    <Pressable
      testID={props.testID}
      accessibilityLabel={props.accessibilityLabel}
      onPress={props.onPress}
      hitSlop={props.hitSlop}
      macos={props.macos}
      class={`${props.class} ${RING}`}
      style={props.style}
    >
      {props.children}
    </Pressable>
  );
}
