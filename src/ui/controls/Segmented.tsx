// A segmented control: one choice of a few, in the system's look in either appearance. It is `nsh/base`'s `Tabs` and `Tab`
// (the tablist role, selected states, arrow keys, Home and End, Space and Return) with a track and a sliding thumb.

import { Text } from "nsh";
import { Tab, Tabs } from "nsh/base";
import { FONT_SIZE, HAIRLINE, RADIUS, segment, SPACE, TOUCH, TRACK_PADDING } from "../tokens";
import { inkOf, isMobile, slop, touchMin, type Surface } from "./base";

export interface SegmentedProps<T extends string> {
  testID: string;
  /** What screen readers call the list ("Language"). */
  label: string;
  options: readonly { id: T; label: string }[];
  value: T;
  onChange: (next: T) => void;
  surface?: Surface;
  /** Only as wide as its labels (the chosen one's heavier weight included, so none is cut to an ellipsis), and centered, rather than the row's whole width. */
  fit?: boolean;
  disabled?: boolean;
}

/** Each segment's test id is `<testID>-<option id>`. */
export function Segmented<T extends string>(props: SegmentedProps<T>) {
  const surface = () => props.surface ?? "card";
  const mobile = isMobile();
  // A segment is a small target (30 on a phone, 24 on a desktop): its press area reaches past it, up and down, on a phone.
  const height = mobile ? TOUCH.segment : 24;
  const reach = slop(height);
  return (
    <Tabs
      testID={props.testID}
      accessibilityLabel={props.label}
      orientation="horizontal"
      class={`flex-row ${props.fit ? "self-center max-w-full shrink-0" : ""} ${props.disabled ? "opacity-50" : ""}`}
      style={{ backgroundColor: segment().track, padding: TRACK_PADDING, borderRadius: RADIUS.control }}
      indicatorClass="shadow-sm"
      indicatorStyle={{
        top: TRACK_PADDING,
        bottom: TRACK_PADDING,
        borderRadius: RADIUS.thumb,
        backgroundColor: segment().thumb,
        borderWidth: HAIRLINE,
        borderColor: segment().thumbEdge,
      }}
    >
      <Each of={props.options}>
        {(o) => {
          const on = () => props.value === o().id;
          return (
            <Tab
              testID={`${props.testID}-${o().id}`}
              accessibilityLabel={o().label}
              selected={on()}
              disabled={props.disabled}
              hitSlop={{ top: reach, bottom: reach }}
              onPress={() => props.onChange(o().id)}
              class={`items-center justify-center min-w-0 focus-visible:ring-2 focus-visible:ring-ring ${props.fit ? "" : "flex-1"}`}
              style={{
                minHeight: height,
                minWidth: touchMin(),
                borderRadius: RADIUS.thumb,
                paddingLeft: mobile ? SPACE.control : SPACE.compact,
                paddingRight: mobile ? SPACE.control : SPACE.compact,
              }}
            >
              <Text
                class={`line-clamp-1 ${on() ? "font-semibold" : ""}`}
                // An unchosen label is still text: the surface's ink holds 4.5:1 on the track (glass/paper's muted ink is 4.34 on dark glass).
                style={{ color: on() ? segment().thumbInk : inkOf(surface()).ink, fontSize: mobile ? FONT_SIZE.caption : FONT_SIZE.footnote }}
              >
                {o().label}
              </Text>
            </Tab>
          );
        }}
      </Each>
    </Tabs>
  );
}
