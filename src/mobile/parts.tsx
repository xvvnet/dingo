// Building blocks of the mobile pages: a scrolling page, a caption, an account's mark and an error banner (shown as a
// notice over the page). The grouped surface, its sections and rows, the segmented control and the buttons are the
// shared controls of `../ui/controls`, named here so a page imports its pieces from one place; what is written here is
// only what the phone's pages have of their own. Colors are the theme's (`../ui/tokens`, `./theme`): pages write none.

import { keyboardFrame, safeAreaInsets, Scroll, signal, Text, View } from "nsh";
import type { JSX } from "nsh";
import { Button } from "../ui/controls/Button";
import { colors, RADIUS } from "../ui/tokens";
import { useNotice, usePaneShown } from "./notices";
import { tabBarInset } from "./state";
import { MAX_COLUMN, SPACE, TYPE } from "./theme";

export { Card, Section } from "../ui/controls/Card";
export { Row } from "../ui/controls/Row";
export { Segmented } from "../ui/controls/Segmented";

/** The share of a balanced page's spare height that goes above it (0.5 would be the exact middle). */
const BALANCE_ABOVE = 0.4;

/**
 * A page that scrolls, clear of the system's bars, its column centered on wide screens.
 * Inside a navigation page the system header (and its large title) already pushes the content down, so only
 * a page with no header of its own (`topInset`, the login page) adds the top safe area.
 *
 * The keyboard is the system's to make room for: the host insets the scroll view by what the keyboard really
 * covers of it (above a tab bar, in a narrow iPad window, under a floating or split keyboard: none) and keeps
 * the focused field in view. Padding the content by the keyboard's height as well would count it twice and
 * move the page as the keyboard comes and goes. A page with no header that fits whole does not bounce, so it
 * cannot be dragged around as if there were more of it.
 */
export function Page(props: {
  children: JSX.Element;
  testID?: string;
  topInset?: boolean;
  bottomInset?: boolean;
  onRefresh?: () => void;
  refreshing?: boolean;
  maxWidth?: number;
  /** Sit a fitting page a little above the middle of the room it has (the login page); off by default. */
  balanced?: boolean;
}) {
  const insets = safeAreaInsets();
  const shown = usePaneShown();
  const viewport = signal(0);
  const content = signal(0);
  const top = () => (props.topInset ? insets().top : 0) + SPACE.compact;
  // The floating tab bar covers the end of the pane: the content ends above it, the last row reachable.
  const bottom = () => (props.bottomInset ? insets().bottom : 0) + SPACE.section + tabBarInset();
  const fits = () => viewport() > 0 && content() + top() + bottom() <= viewport() + 0.5;
  // `balanced`: a page that fits whole puts a share of the room left over above its content, so on a tall
  // screen it sits a little above the middle rather than hugging the top. The room is what the page really
  // has: the viewport less the keyboard (a keyboard that covers nothing only makes it lift less), measured
  // against the content itself, never the padding, so this cannot feed back into itself. The lift never
  // exceeds that room, so it adds no height the page could scroll by, and with no room left it is nothing.
  const lift = () => {
    if (!props.balanced) return 0;
    const spare = viewport() - keyboardFrame().height - content() - top() - bottom();
    return spare > 0 ? Math.round(spare * BALANCE_ABOVE) : 0;
  };
  return (
    <Scroll
      testID={props.testID}
      class="flex-1 bg-background"
      keyboardDismissMode="interactive"
      keyboardShouldPersistTaps="handled"
      // Only the page in front answers a tap on the status bar: UIKit scrolls none when several could.
      scrollsToTop={shown()}
      bounces={props.onRefresh !== undefined || !props.topInset || !fits()}
      onRefresh={props.onRefresh}
      refreshing={props.refreshing}
      onLayout={(e) => viewport.set(e.bounds.size.height)}
      scrollbarInset={{ bottom: tabBarInset() }}
      contentStyle={{
        paddingTop: top() + lift(),
        paddingBottom: bottom(),
        paddingLeft: Math.max(SPACE.page, insets().left),
        paddingRight: Math.max(SPACE.page, insets().right),
        alignItems: "center",
      }}
    >
      <View class="w-full" style={{ gap: SPACE.section, maxWidth: props.maxWidth ?? MAX_COLUMN }} onLayout={(e) => content.set(e.bounds.size.height)}>
        {props.children}
      </View>
    </Scroll>
  );
}

/**
 * A line of small text in the muted ink, inset to where a card's text starts: a section's title (`header`), the
 * footnote under one, or a line of help (`size`). `selectable`: it can be copied.
 */
export function Caption(props: { children: JSX.Element; header?: boolean; size?: "caption" | "footnote" | "help"; testID?: string; selectable?: boolean }) {
  const text = (
    <Text
      testID={props.testID}
      role={props.header ? "header" : undefined}
      class={`${TYPE[props.size ?? "caption"]} text-muted-foreground`}
      style={{ paddingLeft: SPACE.card, paddingRight: SPACE.card }}
    >
      {props.children}
    </Text>
  );
  return <If when={props.selectable} else={text}><View selectable>{text}</View></If>;
}

/** The round mark of an account: its initial on the ember. */
export function Avatar(props: { initial: string }) {
  return (
    <View class="w-10 h-10 items-center justify-center" style={{ backgroundColor: colors().brand, borderRadius: RADIUS.pill }}>
      <Text class={`${TYPE.headline} font-semibold`} style={{ color: colors().onAccent }}>
        {props.initial}
      </Text>
    </View>
  );
}

/**
 * An error the user should read, with a way to close it. It shows as the system's passing notice, over the
 * top of the screen rather than in the page (`./notices`), so the page keeps its place; where it is written
 * only says which page it belongs to (a hidden tab's waits for its tab). `onDismiss` hears the close, to clear
 * the error; without one the notice is only hidden until the message changes.
 */
export function Banner(props: { testID: string; message: string; dismissLabel?: string; onDismiss?: () => void }): JSX.Element {
  useNotice(props);
  return null;
}

/** The ember button of a page's one main action. */
export function PrimaryButton(props: { testID: string; label: string; onPress: () => void; busy?: boolean; disabled?: boolean }) {
  return <Button testID={props.testID} label={props.label} onPress={props.onPress} loading={props.busy} disabled={props.disabled} />;
}

/** A quieter action: text in the accent. */
export function TextButton(props: { testID: string; label: string; onPress: () => void; disabled?: boolean }) {
  return <Button variant="text" testID={props.testID} label={props.label} onPress={props.onPress} disabled={props.disabled} />;
}
