// Building blocks of the mobile pages: a scrolling page of grouped sections, rows, a segmented control
// and an error banner, in the system's grouped style with the ember accent.

import { keyboardFrame, openUrl, safeAreaInsets, Scroll, signal, Text, View } from "nsh";
import type { JSX } from "nsh";
import { Button, Tab, Tabs } from "nsh/base";
import { t } from "nsh/i18n";
import { MAX_COLUMN, palette } from "./theme";

/**
 * A page that scrolls, clear of the system's bars and the keyboard, its column centered on wide screens.
 * Inside a navigation page the system header (and its large title) already pushes the content down, so only
 * a page with no header of its own (`topInset`, the login page) adds the top safe area.
 */
export function Page(props: {
  children: JSX.Element;
  testID?: string;
  topInset?: boolean;
  bottomInset?: boolean;
  onRefresh?: () => void;
  refreshing?: boolean;
  maxWidth?: number;
}) {
  const insets = safeAreaInsets();
  // The keyboard covers the home indicator's area, so it replaces the bottom inset rather than adding to it.
  const bottom = () => {
    const keyboard = keyboardFrame().height;
    return keyboard > 0 ? keyboard + 12 : (props.bottomInset ? insets().bottom : 0) + 28;
  };
  return (
    <Scroll
      testID={props.testID}
      class="flex-1"
      style={{ backgroundColor: palette().page }}
      keyboardDismissMode="interactive"
      keyboardShouldPersistTaps="handled"
      onRefresh={props.onRefresh}
      refreshing={props.refreshing}
      contentStyle={{
        paddingTop: (props.topInset ? insets().top : 0) + 8,
        paddingBottom: bottom(),
        paddingLeft: Math.max(16, insets().left),
        paddingRight: Math.max(16, insets().right),
        alignItems: "center",
      }}
    >
      <View class="w-full gap-6" style={{ maxWidth: props.maxWidth ?? MAX_COLUMN }}>
        {props.children}
      </View>
    </Scroll>
  );
}

/** A titled group of rows on a card, with an optional footnote. */
export function Section(props: { title?: string; footer?: string | null; children: JSX.Element; testID?: string }) {
  return (
    <View testID={props.testID} class="gap-1.5">
      <If when={props.title}>
        <Text role="header" class="px-4 text-[13px]" style={{ color: palette().muted }}>
          {props.title}
        </Text>
      </If>
      <View class="rounded-[12px] overflow-hidden" style={{ backgroundColor: palette().card }}>
        {props.children}
      </View>
      <If when={props.footer}>
        <Text class="px-4 text-[12px] leading-4" style={{ color: palette().muted }}>
          {props.footer}
        </Text>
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
  const color = () => (props.tone === "danger" ? palette().danger : props.tone === "accent" ? palette().accent : palette().ink);
  const body = (
    <View
      class={`flex-row items-center gap-3 min-h-[44px] py-2.5 pr-4 ml-4 ${props.first === false ? "border-t" : ""}`}
      style={{ borderColor: palette().line, borderTopWidth: props.first === false ? 0.5 : 0 }}
    >
      <Text class={`text-[16px] ${props.tone && props.tone !== "plain" ? "" : "flex-1"} min-w-0`} style={{ color: color() }}>
        {props.label}
      </Text>
      <If when={props.tone && props.tone !== "plain"}>
        <View class="flex-1" />
      </If>
      <If when={props.value}>
        <View selectable class="shrink">
          <Text class={`text-[15px] text-right line-clamp-2 ${props.mono ? "font-mono" : ""}`} style={{ color: palette().muted, fontVariant: ["tabular-nums"] }}>
            {props.value}
          </Text>
        </View>
      </If>
      {props.children}
      <If when={props.chevron}>
        <Text accessibilityElementsHidden class="text-[17px]" style={{ color: palette().faint }}>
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

/** A segmented control: one choice of a few, the system's look in the ember-free neutral fill. */
export function Segmented<T extends string>(props: {
  testID: string;
  label: string;
  options: readonly { id: T; label: string }[];
  value: T;
  onChange: (next: T) => void;
  dark?: boolean;
}) {
  const fill = () => (props.dark ? "rgba(255,255,255,0.08)" : palette().fill);
  return (
    <Tabs
      testID={props.testID}
      accessibilityLabel={props.label}
      orientation="horizontal"
      class="flex-row p-[2px] rounded-[9px]"
      style={{ backgroundColor: fill() }}
      indicatorClass="inset-y-[2px] rounded-[7px] shadow-sm"
      indicatorStyle={{ backgroundColor: props.dark ? "rgba(255,255,255,0.2)" : palette().card }}
    >
      <Each of={props.options}>
        {(o) => (
          <Tab
            testID={`${props.testID}-${o().id}`}
            selected={props.value === o().id}
            onPress={() => props.onChange(o().id)}
            class="flex-1 min-h-[30px] px-3 rounded-[7px] items-center justify-center"
          >
            <Text
              class={`text-[13px] line-clamp-1 ${props.value === o().id ? "font-semibold" : ""}`}
              style={{ color: props.dark ? (props.value === o().id ? "#FFFFFF" : "rgba(255,255,255,0.6)") : palette().ink }}
            >
              {o().label}
            </Text>
          </Tab>
        )}
      </Each>
    </Tabs>
  );
}

/** An error the user should read, with a way to dismiss it. */
export function Banner(props: { testID: string; message: string; dismissLabel?: string; onDismiss?: () => void }) {
  return (
    <View
      testID={props.testID}
      role="alert"
      accessibilityLiveRegion="assertive"
      class="flex-row items-center gap-3 rounded-[12px] px-4 py-3"
      style={{ backgroundColor: "rgba(255,69,58,0.12)" }}
    >
      <Text class="flex-1 text-[14px] leading-5" style={{ color: palette().danger }}>
        {props.message}
      </Text>
      <If when={props.onDismiss}>
        <Button testID={`${props.testID}-dismiss`} accessibilityLabel={props.dismissLabel ?? ""} onPress={() => props.onDismiss?.()} hitSlop={10} class="active:opacity-60">
          <Text class="text-[14px] font-medium" style={{ color: palette().danger }}>
            {props.dismissLabel}
          </Text>
        </Button>
      </If>
    </View>
  );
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
      class="min-h-[50px] rounded-[12px] bg-[#FF5A36] items-center justify-center px-4 active:opacity-80 disabled:opacity-50"
    >
      <Text class="text-[17px] font-semibold text-white">{props.label}</Text>
    </Button>
  );
}

/** A quieter action: text in the accent. */
export function TextButton(props: { testID: string; label: string; onPress: () => void; disabled?: boolean }) {
  return (
    <Button testID={props.testID} accessibilityLabel={props.label} disabled={props.disabled} onPress={props.onPress} hitSlop={8} class="min-h-[44px] items-center justify-center px-2 active:opacity-60 disabled:opacity-40">
      <Text class="text-[16px]" style={{ color: palette().accent }}>
        {props.label}
      </Text>
    </Button>
  );
}

/** The full privacy notice, on GitHub: the Chinese text first, the English one when the app reads English. */
export function PrivacyLink(props: { testID: string }) {
  const failed = signal(false);
  const url = () => t("mobile.privacy.url");
  const open = async () => {
    const { opened } = await openUrl(url());
    failed.set(!opened);
  };
  return (
    <View class="items-center">
      <Button
        testID={props.testID}
        role="link"
        accessibilityLabel={t("mobile.privacy.linkLabel")}
        accessibilityHint={t("mobile.privacy.linkHint")}
        onPress={() => void open()}
        class="min-h-[44px] px-3 items-center justify-center active:opacity-60"
      >
        <Text class="text-[13px] underline" style={{ color: palette().accent }}>
          {t("mobile.privacy.link")}
        </Text>
      </Button>
      <If when={failed()}>
        <View selectable>
          <Text testID={`${props.testID}-url`} class="px-4 pb-2 text-[12px] leading-4 text-center" style={{ color: palette().muted }}>
            {url()}
          </Text>
        </View>
      </If>
    </View>
  );
}
