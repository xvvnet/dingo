// The restart prompt of a downloaded update: one quiet line under the toolbar, on every page (signed in or not).
//
// Updates are found and downloaded in the background (`startAutoUpdate`); this is the only place the app asks the
// user anything about them, because installing restarts the app and so stops the VPN. "Later" puts it off until the
// next launch; Settings keeps the same restart button.

import { Text, token, View } from "nsh";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { installDownloadedUpdate, postponeInstall, retryUpdate, updateNotice } from "../update";
import { Pill } from "../settingsParts";
import { Button } from "./controls/Button";
import { Card } from "./controls/Card";
import { FONT_SIZE, LEADING, SPACE } from "./tokens";

/**
 * `surface` is the window's: `glass` on the overview, settings and sign-in; `paper` on the flow page. The flow page is
 * light in both appearances while the paper follows the system's, so on it the notice is a card of its own: the paper's
 * opaque surface under its ink, legible on that page in either appearance.
 */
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
        <Card
          testID="update-notice"
          surface={paper() ? "paper" : "glass"}
          fill={paper() ? () => token("paper-surface") : undefined}
          class="mx-3 mb-2"
        >
          <View role="status" accessibilityLiveRegion="polite" class="flex-row items-center px-3 py-2" style={{ gap: SPACE.control }}>
            <Text
              testID="update-notice-text"
              class={`flex-1 min-w-0 ${n().kind === "error" ? "text-destructive" : paper() ? "text-paper-ink" : "text-glass-ink"}`}
              style={{ fontSize: FONT_SIZE.footnote, lineHeight: LEADING.footnote }}
            >
              {message()}
            </Text>
            <If when={n().kind === "ready"}>
              <Button testID="update-notice-later" label={t("notice.later")} onPress={postponeInstall} variant="text" size="compact" surface={paper() ? "paper" : "glass"} class="shrink-0" />
              <Pill testID="update-notice-restart" label={t("update.restart")} accent surface={paper() ? "paper" : "glass"} onPress={() => void installDownloadedUpdate()} />
            </If>
            <If when={n().kind === "error"}>
              <Pill testID="update-notice-retry" label={t("update.retry")} surface={paper() ? "paper" : "glass"} onPress={() => void retryUpdate()} />
            </If>
          </View>
        </Card>
      )}
    </If>
  );
}
