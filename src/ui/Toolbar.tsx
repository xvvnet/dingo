// The window's shared toolbar: it is the title bar (drags the window, clears the traffic lights),
// carries the overview / flow (概览 / 流向) switcher in its middle and the settings button at its right.
// On Windows the settings button moves to the left and the bar ends in the app's own caption buttons
// (minimize, maximize where the page allows it, close), which the system hit-tests as its own.

import { Text, token, View, type JSX } from "nsh";
import { Button, Tab, Tabs, TitleBar } from "nsh/base";
import { currentWindow } from "nsh/desktop";
import { t } from "nsh/i18n";
import { IS_WINDOWS, shortcutLabel } from "../platform";
import { RING } from "./controls/base";
import { IconButton } from "./controls/Button";
import { Icon, Lucide } from "./icons/Icon";
import { MOTION } from "./motion";
import { FONT_SIZE, HAIRLINE, RADIUS, SPACE, TRACK_PADDING, value } from "./tokens";

export type Page = "overview" | "flow" | "settings";

/** The title bar's height: the traffic lights are centered in it (the window's `titleBar.height`). */
export const TOOLBAR_HEIGHT = 52;

/**
 * What the bar writes with, on the surface under it. `glass` (the overview, settings, sign-in and setup) is the system's
 * glass and follows its appearance live; `paper` is the flow page's, which is light paper whatever the appearance, so
 * it takes the light appearance's inks (reactive on `glass`: the tokens are read where they are painted).
 */
function part(paper: boolean, name: "ink" | "muted" | "faint" | "line" | "well"): string {
  return paper ? value("light", `paper-light-${name}`) : token(`glass-${name}`);
}

/** The switcher's track and thumb on the surface, as the segmented control's tokens give them. */
function segmentPart(paper: boolean, name: "track" | "thumb" | "thumb-edge" | "thumb-ink"): string {
  return paper ? value("light", name) : token(name);
}

export function Toolbar(props: {
  surface: "glass" | "paper";
  /** Which switcher tab is current; none on pages without the switcher (login, settings). */
  page?: Page;
  onPage?: (page: Page) => void;
  onSettings?: () => void;
  onBack?: () => void;
  title?: string;
  /** Before the settings button (the flow page's status and switch). */
  trailing?: JSX.Element;
  /** Windows: the window can be maximized, so the bar shows a maximize button. */
  maximizable?: boolean;
  /** Windows only (for tests): draw the caption buttons whatever the platform. */
  windows?: boolean;
}) {
  const windows = () => props.windows ?? IS_WINDOWS;
  const paper = () => props.surface === "paper";

  return (
    <TitleBar class={`flex-row items-center gap-2 relative ${windows() ? "pl-3 pr-0" : "pl-4 pr-3"}`} style={{ height: TOOLBAR_HEIGHT }}>
      <View class="flex-1 flex-row items-center gap-2.5">
        {/* An 80pt leading gutter keeps the back button clear of the macOS traffic lights. */}
        <If when={props.onBack && !windows()}>
          <View class="w-20 h-7 shrink-0" style={{ pointerEvents: "none" }} />
        </If>
        <If when={props.onBack}>
          {(back) => <BarButton testID="settings-back" label={t("toolbar.back")} icon={Lucide.ArrowLeft} onPress={() => back()()} paper={paper()} />}
        </If>
        {/* Windows keeps the right end for its caption buttons: the settings button leads instead. */}
        <If when={windows() && props.onSettings}>
          <SettingsButton open={() => props.onSettings?.()} paper={paper()} />
        </If>
      </View>

      <View class={`flex-1 flex-row items-center justify-end ${windows() ? "gap-2 self-stretch" : "gap-3"}`}>
        {props.trailing}
        <If when={!windows() && props.onSettings}>
          <SettingsButton open={() => props.onSettings?.()} paper={paper()} />
        </If>
        <If when={windows()}>
          <CaptionButtons paper={paper()} maximizable={!!props.maximizable} />
        </If>
      </View>
      {/* The middle sits in the window's true center, whatever the traffic lights take at the left. */}
      <View class="absolute inset-y-0 left-0 right-0 flex-row items-center justify-center" style={{ pointerEvents: "box-none" }}>
        <If
          when={props.page && props.onPage}
          else={
            <If when={props.title}>
              <Text role="header" class="font-semibold" style={{ color: part(paper(), "ink"), fontSize: FONT_SIZE.caption }}>
                {props.title}
              </Text>
            </If>
          }
        >
          <Tabs
            testID="page-tabs"
            accessibilityLabel={t("toolbar.views")}
            orientation="horizontal"
            class="flex-row"
            style={{
              backgroundColor: segmentPart(paper(), "track"),
              padding: TRACK_PADDING,
              borderRadius: RADIUS.control,
              borderWidth: HAIRLINE,
              borderColor: part(paper(), "line"),
            }}
            indicatorClass="shadow-sm"
            indicatorStyle={{
              top: TRACK_PADDING,
              bottom: TRACK_PADDING,
              borderRadius: RADIUS.thumb,
              backgroundColor: segmentPart(paper(), "thumb"),
              borderWidth: HAIRLINE,
              borderColor: segmentPart(paper(), "thumb-edge"),
            }}
          >
            <PageTab id="overview" label={t("toolbar.overview")} icon={Lucide.Activity} {...props} />
            <PageTab id="flow" label={t("toolbar.flow")} icon={Lucide.Workflow} {...props} />
          </Tabs>
        </If>
      </View>

    </TitleBar>
  );
}

/**
 * A round icon button of the bar: the controls' `IconButton` on the glass. On the flow page's fixed light paper it is the
 * same capsule written from the light paper's tokens (the controls' own `paper` surface follows the system's appearance,
 * and this page does not).
 */
function BarButton(props: { testID: string; label: string; icon: string; onPress: () => void; paper: boolean }) {
  return (
    <If
      when={props.paper}
      else={<IconButton testID={props.testID} label={props.label} icon={props.icon} onPress={props.onPress} surface="glass" />}
    >
      <Button
        testID={props.testID}
        accessibilityLabel={props.label}
        tooltip={props.label}
        onPress={props.onPress}
        class={`items-center justify-center shrink-0 border hover:opacity-80 active:opacity-60 ${RING}`}
        style={{
          width: 28,
          height: 28,
          borderRadius: RADIUS.pill,
          backgroundColor: part(true, "well"),
          borderColor: part(true, "line"),
        }}
      >
        <Icon icon={props.icon} size={14} strokeWidth={2.2} color={part(true, "ink")} />
      </Button>
    </If>
  );
}

function SettingsButton(props: { open: () => void; paper: boolean }) {
  // The shortcut is part of its name: the tooltip shows it, and screen readers read it as the app menu does.
  return (
    <BarButton testID="open-settings" label={t("toolbar.settingsTip", { key: shortcutLabel(",") })} icon={Lucide.Settings} onPress={props.open} paper={props.paper} />
  );
}

/** Windows 11's caption button width; the bar's height is theirs too. */
export const CAPTION_WIDTH = 46;
/** The close button's fill under the pointer and pressed: the system's caption red, which no theme token stands for. */
const CLOSE_HOVER = "#C42B1C";
const CLOSE_PRESSED = "#B22A1B";

/** Windows' minimize, maximize and close, drawn by the app in its own bar and hit-tested by the system as its own (snap layouts over maximize). */
function CaptionButtons(props: { paper: boolean; maximizable: boolean }) {
  const win = currentWindow();
  const maximized = () => win.state()?.mode === "maximized";
  return (
    <View testID="caption-buttons" class="flex-row self-stretch">
      <Caption control="minimize" icon={Lucide.Minus} label={t("window.minimize")} paper={props.paper} />
      <If when={props.maximizable}>
        <Caption
          control="maximize"
          icon={maximized() ? Lucide.Copy : Lucide.Square}
          label={maximized() ? t("window.restore") : t("window.maximize")}
          paper={props.paper}
        />
      </If>
      <Caption control="close" icon={Lucide.X} label={t("window.close")} paper={props.paper} />
    </View>
  );
}

function Caption(props: { control: "minimize" | "maximize" | "close"; icon: string; label: string; paper: boolean }) {
  const close = props.control === "close";
  const hover = () => (close ? CLOSE_HOVER : part(props.paper, "well"));
  const pressed = () => (close ? CLOSE_PRESSED : part(props.paper, "line"));
  // The glyph is drawn, not typed; under the pointer the close glyph turns white on the red.
  const size = props.control === "maximize" && props.icon === Lucide.Copy ? 11 : 12;
  return (
    <View
      testID={`window-${props.control}`}
      accessible
      role="button"
      accessibilityLabel={props.label}
      tooltip={props.label}
      desktop={{ windowControl: props.control }}
      class="group items-center justify-center self-stretch"
      style={{ width: CAPTION_WIDTH }}
      hoverStyle={{ backgroundColor: hover() }}
      activeStyle={{ backgroundColor: pressed() }}
    >
      <View class={close ? "group-hover:hidden" : ""}>
        <Icon icon={props.icon} size={size} strokeWidth={1.6} color={() => part(props.paper, "ink")} />
      </View>
      <If when={close}>
        <View class="hidden group-hover:flex">
          <Icon icon={props.icon} size={size} strokeWidth={1.6} color="#FFFFFF" />
        </View>
      </If>
    </View>
  );
}

function PageTab(props: { id: Page; label: string; icon: string; surface: "glass" | "paper"; page?: Page; onPage?: (page: Page) => void }) {
  const paper = () => props.surface === "paper";
  const selected = () => props.page === props.id;
  const color = () => (selected() ? segmentPart(paper(), "thumb-ink") : part(paper(), "muted"));
  return (
    <Tab
      testID={`tab-${props.id}`}
      selected={selected()}
      onPress={() => props.onPage?.(props.id)}
      class={`flex-row items-center focus-visible:ring-2 focus-visible:ring-ring ${MOTION.colors}`}
      style={{ gap: SPACE.compact - 3, paddingLeft: 13, paddingRight: 13, paddingTop: 4, paddingBottom: 4, borderRadius: RADIUS.thumb }}
    >
      <Icon icon={props.icon} size={14} strokeWidth={selected() ? 2.2 : 2} color={color} />
      <Text class="font-medium" style={{ color: color(), fontSize: FONT_SIZE.footnote }}>
        {props.label}
      </Text>
    </Tab>
  );
}
