// The window's shared toolbar: it is the title bar (drags the window, clears the traffic lights),
// carries the overview / flow (概览 / 流向) switcher in its middle and the settings button at its right.
// On Windows the settings button moves to the left and the bar ends in the app's own caption buttons
// (minimize, maximize where the page allows it, close), which the system hit-tests as its own.

import { Text, View, type JSX } from "nsh";
import { Button, Tab, Tabs, TitleBar } from "nsh/base";
import { currentWindow } from "nsh/desktop";
import { t } from "nsh/i18n";
import { IS_WINDOWS, shortcutLabel } from "../platform";
import { Glyph } from "./glyphs";
import { GLASS, PAPER } from "./theme";

export type Page = "overview" | "flow" | "settings";

/** The title bar's height: the traffic lights are centered in it (the window's `titleBar.height`). */
export const TOOLBAR_HEIGHT = 52;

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
  const ink = () => (paper() ? PAPER.ink : GLASS.ink);
  const soft = () => (paper() ? "rgba(29,29,31,0.62)" : "rgba(255,255,255,0.72)");
  const button = () =>
    `w-7 h-7 rounded-full items-center justify-center border ${
      paper() ? "bg-black/5 border-black/10 hover:bg-black/10" : "bg-white/10 border-white/10 hover:bg-white/15"
    } active:opacity-80 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/60`;

  return (
    <TitleBar class={`flex-row items-center gap-2 relative ${windows() ? "pl-3 pr-0" : "pl-4 pr-3"}`} style={{ height: TOOLBAR_HEIGHT }}>
      <View class="flex-1 flex-row items-center gap-2.5">
        {/* An 80pt leading gutter keeps the back button clear of the macOS traffic lights. */}
        <If when={props.onBack && !windows()}>
          <View class="w-20 h-7 shrink-0" style={{ pointerEvents: "none" }} />
        </If>
        <If when={props.onBack}>
          {(back) => (
            <Button testID="settings-back" accessibilityLabel={t("toolbar.back")} tooltip={t("toolbar.back")} onPress={() => back()()} class={button()}>
              <Glyph name="back" size={14} weight={2.2} color={soft} />
            </Button>
          )}
        </If>
        {/* Windows keeps the right end for its caption buttons: the settings button leads instead. */}
        <If when={windows() && props.onSettings}>
          <SettingsButton open={() => props.onSettings?.()} class={button()} color={soft} />
        </If>
      </View>

      <View class={`flex-1 flex-row items-center justify-end ${windows() ? "gap-2 self-stretch" : "gap-3"}`}>
        {props.trailing}
        <If when={!windows() && props.onSettings}>
          <SettingsButton open={() => props.onSettings?.()} class={button()} color={soft} />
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
              <Text role="header" class="text-[13px] font-semibold" style={{ color: ink() }}>
                {props.title}
              </Text>
            </If>
          }
        >
          <Tabs
            testID="page-tabs"
            accessibilityLabel={t("toolbar.views")}
            orientation="horizontal"
            class={`flex-row p-[2px] rounded-[9px] border ${paper() ? "bg-black/5 border-black/5" : "bg-white/[0.07] border-white/10"}`}
            indicatorClass={`inset-y-[2px] rounded-[7px] shadow-sm ${paper() ? "bg-white" : "bg-white/[0.16]"}`}
          >
            <PageTab id="overview" label={t("toolbar.overview")} icon="wave" {...props} />
            <PageTab id="flow" label={t("toolbar.flow")} icon="flow" {...props} />
          </Tabs>
        </If>
      </View>

    </TitleBar>
  );
}

function SettingsButton(props: { open: () => void; class: string; color: () => string }) {
  return (
    <Button
      testID="open-settings"
      accessibilityLabel={t("toolbar.settings")}
      tooltip={t("toolbar.settingsTip", { key: shortcutLabel(",") })}
      onPress={props.open}
      class={props.class}
    >
      <Glyph name="gear" size={15} weight={1.7} color={props.color} />
    </Button>
  );
}

/** Segoe's caption glyphs: Fluent Icons on Windows 11, MDL2 Assets on Windows 10 (the same code points). */
const CAPTION_FONT = "'Segoe Fluent Icons', 'Segoe MDL2 Assets'";
const CAPTION_GLYPH = { minimize: "\uE921", maximize: "\uE922", restore: "\uE923", close: "\uE8BB" } as const;
/** Windows 11's caption button width; the bar's height is theirs too. */
export const CAPTION_WIDTH = 46;

/** Windows' minimize, maximize and close, drawn by the app in its own bar and hit-tested by the system as its own (snap layouts over maximize). */
function CaptionButtons(props: { paper: boolean; maximizable: boolean }) {
  const win = currentWindow();
  const maximized = () => win.state()?.mode === "maximized";
  return (
    <View testID="caption-buttons" class="flex-row self-stretch">
      <Caption control="minimize" glyph={CAPTION_GLYPH.minimize} label={t("window.minimize")} paper={props.paper} />
      <If when={props.maximizable}>
        <Caption
          control="maximize"
          glyph={maximized() ? CAPTION_GLYPH.restore : CAPTION_GLYPH.maximize}
          label={maximized() ? t("window.restore") : t("window.maximize")}
          paper={props.paper}
        />
      </If>
      <Caption control="close" glyph={CAPTION_GLYPH.close} label={t("window.close")} paper={props.paper} />
    </View>
  );
}

function Caption(props: { control: "minimize" | "maximize" | "close"; glyph: string; label: string; paper: boolean }) {
  const close = props.control === "close";
  const hover = close ? "#C42B1C" : props.paper ? "rgba(0,0,0,0.06)" : "rgba(255,255,255,0.08)";
  const ink = props.paper ? "text-[#1d1d1f]" : "text-white/90";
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
      hoverStyle={{ backgroundColor: hover }}
      activeStyle={{ backgroundColor: close ? "#B22A1B" : props.paper ? "rgba(0,0,0,0.1)" : "rgba(255,255,255,0.12)" }}
    >
      <Text class={`text-[10px] ${ink} ${close ? "group-hover:text-white" : ""}`} style={{ fontFamily: CAPTION_FONT }}>
        {props.glyph}
      </Text>
    </View>
  );
}

function PageTab(props: { id: Page; label: string; icon: "wave" | "flow"; surface: "glass" | "paper"; page?: Page; onPage?: (page: Page) => void }) {
  const selected = () => props.page === props.id;
  const color = () => {
    const paper = props.surface === "paper";
    if (selected()) return paper ? "#000000" : "#FFFFFF";
    return paper ? "rgba(0,0,0,0.6)" : "rgba(255,255,255,0.64)";
  };
  return (
    <Tab
      testID={`tab-${props.id}`}
      selected={selected()}
      onPress={() => props.onPage?.(props.id)}
      class="flex-row items-center gap-[5px] px-[13px] py-[4px] rounded-[7px]"
    >
      <Glyph name={props.icon} size={14} color={color} />
      <Text class="text-[12px] font-medium" style={{ color: color() }}>
        {props.label}
      </Text>
    </Tab>
  );
}
