// Building blocks of the mobile pages: a scrolling page of grouped sections, rows, a segmented control
// and an error banner (shown as a notice over the page), in the system's grouped style with the ember accent.
// Colors are the theme's: NSH's tokens as classes (`bg-card`, `text-muted-foreground`, `border-border`, ...) where
// it has one, `palette()` for the few roles it has not (`./theme`). Pages compose these and write neither.

import { keyboardFrame, safeAreaInsets, Scroll, signal, Text, View } from "nsh";
import type { JSX, ViewStyle } from "nsh";
import { Button, Tab, Tabs } from "nsh/base";
import { useNotice, usePaneShown } from "./notices";
import { tabBarInset } from "./state";
import { applyMobileTheme, HAIRLINE, MAX_COLUMN, palette, RADIUS, SPACE, TRACK_PADDING, TYPE } from "./theme";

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
  applyMobileTheme();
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
 * A card: the grouped surface of the system, its large corner clipping what is on it. `surface` is another fill
 * than the card's own (the live card's); `style` is what the card adds, such as its padding.
 */
export function Card(props: { children: JSX.Element; testID?: string; surface?: () => string; style?: ViewStyle }) {
  return (
    <View
      testID={props.testID}
      class={`overflow-hidden ${props.surface ? "" : "bg-card"}`}
      style={{ backgroundColor: props.surface?.(), borderRadius: RADIUS.card, ...props.style }}
    >
      {props.children}
    </View>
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
    <View class="w-10 h-10 items-center justify-center" style={{ backgroundColor: palette().brand, borderRadius: RADIUS.pill }}>
      <Text class={`${TYPE.headline} font-semibold text-primary-foreground`}>{props.initial}</Text>
    </View>
  );
}

/** The hairline above a row that follows another, in a card: the divider is the row's own top edge. */
export function topLine(on: boolean): ViewStyle {
  return { borderTopWidth: on ? HAIRLINE : 0 };
}

/** A titled group of rows on a card, with an optional footnote. */
export function Section(props: { title?: string; footer?: string | null; children: JSX.Element; testID?: string }) {
  return (
    <View testID={props.testID} style={{ gap: SPACE.compact }}>
      <If when={props.title}>
        <Caption header>{props.title}</Caption>
      </If>
      <Card testID={props.testID ? `${props.testID}-card` : undefined}>{props.children}</Card>
      <If when={props.footer}>
        <Caption size="footnote">{props.footer}</Caption>
      </If>
    </View>
  );
}

/** One row: a label, a value, and a chevron when it opens a page. Divided from the row above unless `first`. */
export function Row(props: {
  label: string;
  value?: string | null;
  first?: boolean;
  testID?: string;
  onPress?: () => void;
  disabled?: boolean;
  chevron?: boolean;
  tone?: "plain" | "accent" | "danger";
  accessibilityLabel?: string;
  children?: JSX.Element;
  mono?: boolean;
}) {
  const color = () => (props.tone === "danger" ? "text-destructive" : props.tone === "accent" ? "text-primary" : "text-foreground");
  const body = (
    <View
      class="flex-row items-center min-h-[44px] border-border"
      style={{
        gap: SPACE.control,
        marginLeft: SPACE.card,
        paddingRight: SPACE.card,
        paddingTop: SPACE.control,
        paddingBottom: SPACE.control,
        ...topLine(props.first === false),
      }}
    >
      <Text class={`${TYPE.body} ${color()} ${props.tone && props.tone !== "plain" ? "" : "flex-1"} min-w-0`}>
        {props.label}
      </Text>
      <If when={props.tone && props.tone !== "plain"}>
        <View class="flex-1" />
      </If>
      <If when={props.value}>
        <View selectable class="shrink">
          <Text class={`${TYPE.value} text-right line-clamp-2 text-muted-foreground ${props.mono ? "font-mono" : ""}`} style={{ fontVariant: ["tabular-nums"] }}>
            {props.value}
          </Text>
        </View>
      </If>
      {props.children}
      <If when={props.chevron}>
        <Text accessibilityElementsHidden class={TYPE.headline} style={{ color: palette().faint }}>
          ›
        </Text>
      </If>
    </View>
  );
  return (
    <If when={props.onPress} else={<View testID={props.testID} accessible accessibilityLabel={props.accessibilityLabel ?? (props.value ? `${props.label} ${props.value}` : props.label)}>{body}</View>}>
      <Button
        testID={props.testID}
        accessibilityLabel={props.accessibilityLabel ?? props.label}
        disabled={props.disabled}
        onPress={() => props.onPress?.()}
        class="active:opacity-60 disabled:opacity-40"
      >
        {body}
      </Button>
    </If>
  );
}

/**
 * A segmented control: one choice of a few, in the system's look in either appearance. The track is the neutral
 * fill; the selected segment is white with a soft shadow in the light, and a lifted grey with a hairline in the
 * dark (a fill as dark as the card would not show which one is selected).
 */
export function Segmented<T extends string>(props: {
  testID: string;
  label: string;
  options: readonly { id: T; label: string }[];
  value: T;
  onChange: (next: T) => void;
}) {
  return (
    <Tabs
      testID={props.testID}
      accessibilityLabel={props.label}
      orientation="horizontal"
      class="flex-row"
      style={{ backgroundColor: palette().track, padding: TRACK_PADDING, borderRadius: RADIUS.control }}
      indicatorClass="shadow-sm"
      indicatorStyle={{
        top: TRACK_PADDING,
        bottom: TRACK_PADDING,
        borderRadius: RADIUS.thumb,
        backgroundColor: palette().thumb,
        borderWidth: HAIRLINE,
        borderColor: palette().thumbEdge,
      }}
    >
      <Each of={props.options}>
        {(o) => (
          <Tab
            testID={`${props.testID}-${o().id}`}
            selected={props.value === o().id}
            onPress={() => props.onChange(o().id)}
            class="flex-1 min-h-[30px] items-center justify-center"
            style={{ borderRadius: RADIUS.thumb, paddingLeft: SPACE.control, paddingRight: SPACE.control }}
          >
            <Text
              class={`${TYPE.caption} line-clamp-1 ${props.value === o().id ? "font-semibold" : "text-foreground"}`}
              style={props.value === o().id ? { color: palette().thumbInk } : undefined}
            >
              {o().label}
            </Text>
          </Tab>
        )}
      </Each>
    </Tabs>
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
  return (
    <Button
      testID={props.testID}
      accessibilityLabel={props.label}
      busy={props.busy}
      disabled={props.disabled}
      onPress={props.onPress}
      class="min-h-[50px] items-center justify-center active:opacity-80 disabled:opacity-50"
      style={{ backgroundColor: palette().brand, borderRadius: RADIUS.pill, paddingLeft: SPACE.card, paddingRight: SPACE.card }}
    >
      <Text class={`${TYPE.headline} font-semibold text-primary-foreground`}>{props.label}</Text>
    </Button>
  );
}

/** A quieter action: text in the accent. */
export function TextButton(props: { testID: string; label: string; onPress: () => void; disabled?: boolean }) {
  return (
    <Button testID={props.testID} accessibilityLabel={props.label} disabled={props.disabled} onPress={props.onPress} hitSlop={SPACE.compact} class="min-h-[44px] items-center justify-center active:opacity-60 disabled:opacity-40" style={{ paddingLeft: SPACE.compact, paddingRight: SPACE.compact }}>
      <Text class={`${TYPE.body} text-primary`}>
        {props.label}
      </Text>
    </Button>
  );
}
