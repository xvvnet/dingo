// One row of a card: a label, its value, and what follows (a control, a chevron). A row with `onPress` is a button that
// opens or does something; without it, a row that reads. The divider is the row's own top edge, so a card of rows needs
// nothing between them.

import { fontScale, Text, View } from "nsh";
import type { JSX } from "nsh";
import { Button as Pressable } from "nsh/base";
import { Icon, Lucide } from "../icons/Icon";
import { colors, FONT_SIZE, HAIRLINE, SPACE, TOUCH } from "../tokens";
import { dangerInk, inkOf, isMobile, LINE, RING, touchMin, type Surface } from "./base";

/** The text scale from which a phone row's value goes under its label: beside it, neither gets the width to read. */
export const STACK_SCALE = 1.3;

export interface RowProps {
  label: string;
  /** Its value on the right, in the muted ink, kept in a copyable view. */
  value?: string | null;
  /** The first row of a card has no divider above it; every other one does. Leave out and it divides: pass `first` on the first. */
  first?: boolean;
  /** The row's; its content, with the divider as its top edge, is `<testID>-body`. */
  testID?: string;
  /** With it the row is a button. */
  onPress?: () => void;
  disabled?: boolean;
  /** Its action is under way (screen readers say busy; presses are refused). */
  loading?: boolean;
  /** A chevron after the value: the row opens a page. */
  chevron?: boolean;
  /** `accent` writes the label as a link, `danger` as what destroys. */
  tone?: "plain" | "accent" | "danger";
  surface?: Surface;
  /** The value in a monospaced face (an address, a key). */
  mono?: boolean;
  /**
   * The value goes under the label, each with the whole width and the value left-aligned and in full: for a long value
   * (an address and its fingerprint). On a phone, text scaled past `STACK_SCALE` stacks every row with a value.
   */
  stacked?: boolean;
  accessibilityLabel?: string;
  accessibilityHint?: string;
  /** What follows the value: a `Switch`, a `Segmented`, a `Button`. A row with one is not one element for screen readers. */
  children?: JSX.Element;
}

export function Row(props: RowProps) {
  const surface = () => props.surface ?? "card";
  const ink = () => inkOf(surface());
  const label = () => (props.tone === "danger" ? dangerInk() : props.tone === "accent" ? colors().accent : ink().ink);
  const mobile = isMobile();
  // On a phone the row's text starts a card's padding in and its divider with it; on a desktop the divider runs edge to edge.
  const stacked = () => !!props.value && (props.stacked === true || (mobile && fontScale() > STACK_SCALE));
  // Only a row with a value can stack; name its parts so tests can measure the stacked label and value.
  const part = (name: string) => (props.testID && props.value ? `${props.testID}-${name}` : undefined);
  const edge = mobile ? SPACE.card : SPACE.control;
  const body = (
    <View
      testID={props.testID ? `${props.testID}-body` : undefined}
      class={`flex-row items-center ${LINE[surface()]}`}
      style={{
        minHeight: mobile ? Math.max(TOUCH.min, touchMin()) : props.children ? 42 : 36,
        gap: SPACE.control,
        marginLeft: mobile ? edge : 0,
        paddingLeft: mobile ? 0 : edge,
        paddingRight: edge,
        paddingTop: SPACE.compact,
        paddingBottom: SPACE.compact,
        borderTopWidth: props.first === true ? 0 : HAIRLINE,
      }}
    >
      <If
        when={stacked()}
        else={
          <>
            <Text testID={part("label")} class="flex-1 min-w-0" style={{ color: label(), fontSize: mobile ? FONT_SIZE.body : FONT_SIZE.caption }}>
              {props.label}
            </Text>
            <If when={props.value}>
              {(value) => (
                <View selectable class="shrink">
                  <Text
                    testID={part("value")}
                    class={`text-right line-clamp-2 ${props.mono ? "font-mono" : ""}`}
                    style={{ color: ink().muted, fontSize: mobile ? FONT_SIZE.value : FONT_SIZE.footnote, fontVariant: ["tabular-nums"] }}
                  >
                    {value()}
                  </Text>
                </View>
              )}
            </If>
          </>
        }
      >
        <View class="flex-1 min-w-0" style={{ gap: SPACE.compact }}>
          <Text testID={part("label")} style={{ color: label(), fontSize: mobile ? FONT_SIZE.body : FONT_SIZE.caption }}>
            {props.label}
          </Text>
          <View selectable>
            <Text
              testID={part("value")}
              class={props.mono ? "font-mono" : ""}
              style={{ color: ink().muted, fontSize: mobile ? FONT_SIZE.value : FONT_SIZE.footnote, fontVariant: ["tabular-nums"] }}
            >
              {props.value}
            </Text>
          </View>
        </View>
      </If>
      {props.children}
      <If when={props.chevron}>
        <Icon icon={Lucide.ChevronRight} size={18} color={() => ink().faint} />
      </If>
    </View>
  );
  const name = () => props.accessibilityLabel ?? (props.value ? `${props.label} ${props.value}` : props.label);
  return (
    <If
      when={props.onPress}
      else={
        <View testID={props.testID} accessible={props.children === undefined} accessibilityLabel={props.children === undefined ? name() : undefined}>
          {body}
        </View>
      }
    >
      <Pressable
        testID={props.testID}
        accessibilityLabel={props.accessibilityLabel ?? name()}
        accessibilityHint={props.accessibilityHint}
        disabled={props.disabled}
        busy={props.loading}
        onPress={() => {
          if (!props.loading) props.onPress?.();
        }}
        class={`active:opacity-60 hover:opacity-90 disabled:opacity-40 ${RING}`}
      >
        {body}
      </Pressable>
    </If>
  );
}
