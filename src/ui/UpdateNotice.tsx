// The restart prompt of a downloaded update: one quiet line under the toolbar, on every page (signed in or not).
//
// Updates are found and downloaded in the background (`startAutoUpdate`); this is the only place the app asks the
// user anything about them, because installing restarts the app and so stops the VPN. "Later" puts it off until the
// next launch; Settings keeps the same restart button.

import { Text, View } from "nsh";
import { Button } from "nsh/base";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { installDownloadedUpdate, postponeInstall, retryUpdate, updateNotice } from "../update";
import { Pill } from "../settingsParts";
import { GLASS, PAPER } from "./theme";

export function UpdateNotice(props: { surface: "glass" | "paper" }) {
  const notice = () => updateNotice();
  const paper = () => props.surface === "paper";
  const connected = () => snapshot().state === "connected";
  const message = () => {
    const n = notice();
    if (!n) return "";
    switch (n.kind) {
      case "ready":
        return connected() ? t("notice.readyConnected", { version: n.version }) : t("notice.ready", { version: n.version });
      case "installing":
        return t("update.installingVersion", { version: n.version });
      case "error":
        return n.text;
    }
  };

  return (
    <If when={notice()}>
      {(n) => (
        <View
          testID="update-notice"
          role="status"
          accessibilityLiveRegion="polite"
          class="flex-row items-center gap-2.5 mx-3 mb-2 px-3 py-2 rounded-[11px] border"
          style={{
            backgroundColor: paper() ? "rgba(0,0,0,0.04)" : GLASS.well,
            borderColor: paper() ? PAPER.line : GLASS.line,
          }}
        >
          <Text
            testID="update-notice-text"
            class="flex-1 min-w-0 text-[12px] leading-4"
            style={{ color: n().kind === "error" ? "#FF6B5E" : paper() ? PAPER.ink : GLASS.ink }}
          >
            {message()}
          </Text>
          <If when={n().kind === "ready"}>
            <NoticeButton testID="update-notice-later" label={t("notice.later")} onPress={postponeInstall} paper={paper()} />
            <Pill testID="update-notice-restart" label={t("update.restart")} accent onPress={() => void installDownloadedUpdate()} />
          </If>
          <If when={n().kind === "error"}>
            <Pill testID="update-notice-retry" label={t("update.retry")} onPress={() => void retryUpdate()} />
          </If>
        </View>
      )}
    </If>
  );
}

/** The plain side of the prompt's two buttons: text only, so "Restart" is the one that stands out. */
function NoticeButton(props: { label: string; onPress: () => void; testID: string; paper: boolean }) {
  return (
    <Button
      testID={props.testID}
      accessibilityLabel={props.label}
      onPress={props.onPress}
      class="h-[22px] px-2 shrink-0 rounded-full items-center justify-center hover:opacity-80 active:opacity-70 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/60"
    >
      <Text class="text-[12px]" style={{ color: props.paper ? PAPER.muted : GLASS.muted }}>
        {props.label}
      </Text>
    </Button>
  );
}
