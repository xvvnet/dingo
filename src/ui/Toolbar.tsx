// The window's shared toolbar: it is the title bar (drags the window, clears the traffic lights),
// carries the overview / flow (概览 / 流向) switcher in its middle and the settings button at its right.

import { Text, View, type JSX } from "nsh";
import { Button, Tab, Tabs, TitleBar } from "nsh/base";
import { t } from "nsh/i18n";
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
}) {
  const paper = () => props.surface === "paper";
  const ink = () => (paper() ? PAPER.ink : GLASS.ink);
  const soft = () => (paper() ? "rgba(29,29,31,0.62)" : "rgba(255,255,255,0.72)");
  const button = () =>
    `w-7 h-7 rounded-full items-center justify-center border ${
      paper() ? "bg-black/5 border-black/10 hover:bg-black/10" : "bg-white/10 border-white/10 hover:bg-white/15"
    } active:opacity-80 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/60`;

  return (
    <TitleBar class="flex-row items-center pl-4 pr-3 gap-2 relative" style={{ height: TOOLBAR_HEIGHT }}>
      <View class="flex-1 flex-row items-center gap-2.5">
        {/* An 80pt leading gutter keeps the back button clear of the macOS traffic lights. */}
        <If when={props.onBack}>
          <View class="w-20 h-7 shrink-0" style={{ pointerEvents: "none" }} />
        </If>
        <If when={props.onBack}>
          {(back) => (
            <Button testID="settings-back" accessibilityLabel={t("toolbar.back")} tooltip={t("toolbar.back")} onPress={() => back()()} class={button()}>
              <Glyph name="back" size={14} weight={2.2} color={soft} />
            </Button>
          )}
        </If>
      </View>

      <View class="flex-1 flex-row items-center justify-end gap-3">
        {props.trailing}
        <If when={props.onSettings}>
          {(open) => (
            <Button testID="open-settings" accessibilityLabel={t("toolbar.settings")} tooltip={t("toolbar.settingsTip")} onPress={() => open()()} class={button()}>
              <Glyph name="gear" size={15} weight={1.7} color={soft} />
            </Button>
          )}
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
