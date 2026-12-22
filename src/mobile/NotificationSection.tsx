// 设置 › Notifications, Android only. The VPN's status notification and the update notices need the system's
// notification permission, which the system dialog asks for once. A user who said no, or who switched the
// notifications off later, is not asked again: this section appears then, and its one row opens the system page of
// Dingo's notifications (their own press, no new permission). While the notifications are on, it is not shown.

import { nativeComponent, signal, type NativeComponentRef } from "nsh";
import { t } from "nsh/i18n";
import { notificationSettingsAvailable } from "./capability";
import { Row, Section } from "./parts";

const NotificationSettings = nativeComponent<{}, { state: { enabled: boolean } }>("dingo.notification-settings", {
  props: [],
  events: ["state"],
});

export function NotificationSection() {
  // `null` until native has said: nothing is shown for a state that is not known.
  const enabled = signal<boolean | null>(null);
  let node: NativeComponentRef | undefined;
  return (
    <If when={notificationSettingsAvailable()}>
      <NotificationSettings
        ref={(n) => { node = n; }}
        testID="notification-state"
        class="absolute w-px h-px"
        style={{ opacity: 0, pointerEvents: "none" }}
        onState={({ enabled: on }) => enabled.set(on)}
      />
      <If when={enabled() === false}>
        <Section testID="settings-notifications">
          <Row
            first
            chevron
            testID="notification-open"
            label={t("mobile.settings.notifications")}
            value={t("mobile.settings.notificationsOff")}
            accessibilityHint={t("mobile.settings.notificationsOpen")}
            onPress={() => node?.command("openSettings")}
          />
        </Section>
      </If>
    </If>
  );
}
