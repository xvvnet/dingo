// Settings: the account and its service, configuration sync, the version and its updates, and signing out.
// On Windows also the startup choices (start with Windows, restore the connection), both off until chosen.

import { Scroll, Text, View, signal } from "nsh";
import { Button, Progress, Switch } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, dismissError, logout, snapshot, sync } from "./client";
import { formatBytes } from "./format";
import { Group, Pill, Row } from "./settingsParts";
import { checkUpdate, currentVersion, downloadFoundUpdate, installDownloadedUpdate, updateErrorText, updateState, type UpdateState } from "./update";
import { askReset, displayUrl, fingerprint, openSetup } from "./setup";
import { LanguagePicker } from "./ui/LanguagePicker";
import { launchAtLoginOn, readLaunchAtLogin, restoreConnectionOn, setLaunchAtLogin, setRestoreConnection } from "./lifecycle";
import { IS_WINDOWS } from "./platform";

interface UpdateView {
  /** What the version row's button says and does. */
  action: string;
  run: () => void;
  disabled: boolean;
  busy: boolean;
  /** A line under the version row, when there is news. */
  status: string | null;
  detail: string | null;
  tone: "plain" | "good" | "bad";
  /** Download progress, 0–100, while downloading. */
  progress: number | null;
  /** The button is the next step the user is asked to take. */
  accent: boolean;
}

function updateView(u: UpdateState): UpdateView {
  const check = () => void checkUpdate();
  const base = { run: check, disabled: false, busy: false, status: null, detail: null, tone: "plain", progress: null, accent: false } as const;
  switch (u.kind) {
    case "checking":
      return { ...base, action: t("update.checking"), disabled: true, busy: true };
    case "unconfigured":
      return { ...base, action: t("update.check"), status: t("update.unconfigured") };
    case "latest":
      return { ...base, action: t("update.check"), status: t("update.latest", { version: u.version }), tone: "good" };
    case "available":
      return {
        ...base,
        action: u.update.canInstall ? t("update.download") : t("update.openPage"),
        accent: true,
        run: () => void downloadFoundUpdate(),
        status: t("update.available", { version: u.update.version }),
        detail: u.update.notes?.trim() || null,
      };
    case "downloading": {
      const pct = u.total && u.total > 0 ? Math.min(100, Math.floor((u.received / u.total) * 100)) : null;
      return {
        ...base,
        action: t("update.downloading"),
        run: () => {},
        disabled: true,
        busy: true,
        status: t("update.downloadingVersion", { version: u.update.version }),
        detail: `${formatBytes(u.received)}${u.total ? ` / ${formatBytes(u.total)}` : ""}`,
        progress: pct,
      };
    }
    case "downloaded":
      return { ...base, action: t("update.restart"), accent: true, run: () => void installDownloadedUpdate(), status: t("update.downloaded", { version: u.update.version }), tone: "good" };
    case "installing":
      return { ...base, action: t("update.installing"), run: () => {}, disabled: true, busy: true, status: t("update.installingVersion", { version: u.update.version }) };
    case "error":
      return { ...base, action: t("update.retry"), status: updateErrorText(u), tone: "bad" };
    default:
      return { ...base, action: t("update.check") };
  }
}

export function Settings() {
  const confirming = signal(false);
  const view = () => updateView(updateState());
  const signedIn = () => snapshot().account !== null;
  const initial = () => Array.from(snapshot().account ?? "?")[0]?.toUpperCase() ?? "?";

  return (
    <View class="flex-1">
      <Scroll class="flex-1" contentClass="gap-3 px-4 pt-1 pb-[18px]">
        <If when={snapshot().error}>
          <View testID="settings-error" role="alert" class="flex-row items-center gap-3 rounded-[11px] border border-[#FF453A]/40 bg-[#FF453A]/10 px-3 py-2.5">
            <Text class="flex-1 text-[12px] leading-4 text-[#FF8A80]">{snapshot().error}</Text>
            <Pill testID="settings-error-dismiss" label={t("settings.dismiss")} onPress={dismissError} />
          </View>
        </If>

        <Group>
          <View testID="settings-account" class="flex-row items-center gap-2.5 px-3 min-h-[56px]" accessible accessibilityLabel={t("settings.accountLabel", { account: snapshot().account ?? t("settings.signedOut") })}>
            <View class="w-8 h-8 rounded-full items-center justify-center bg-[#7A6AF5] border border-white/20">
              <Text class="text-[14px] font-semibold text-white">{initial()}</Text>
            </View>
            <Text class="flex-1 min-w-0 text-[14px] font-medium text-white/90 line-clamp-1">{snapshot().account ?? t("settings.signedOut")}</Text>
          </View>
        </Group>

        <Group testID="settings-service">
          <Row label={t("service.label")} value={snapshot().configured ? null : t("status.unconfigured")}>
            <Pill testID="service-change" label={snapshot().configured ? t("service.change") : t("service.setUp")} onPress={openSetup} disabled={busy()} />
          </Row>
          <If when={snapshot().serverUrl}>
            {(url) => (
              <View testID="service-detail" selectable class="gap-0.5 px-3 pb-2.5 -mt-1.5">
                <Text testID="service-url" class="text-[12px] text-white/80 line-clamp-2">{displayUrl(url())}</Text>
                <If when={fingerprint(snapshot().serverKey)}>
                  {(fp) => (
                    <Text testID="service-fingerprint" class="text-[11px] font-mono text-[rgba(235,235,245,0.5)]">
                      {t("service.fingerprintValue", { value: fp() })}
                    </Text>
                  )}
                </If>
              </View>
            )}
          </If>
          <If when={snapshot().hasDefaultServer && snapshot().isCustomServer}>
            <Row first={false} label={t("service.custom")}>
              <Pill testID="service-reset" label={t("service.useDefault")} onPress={askReset} disabled={busy()} />
            </Row>
          </If>
        </Group>

        <Group testID="settings-language">
          <View class="gap-2 px-3 py-2.5">
            <Text class="text-[13px] text-white/90 line-clamp-1">{t("lang.label")}</Text>
            <LanguagePicker wide />
          </View>
        </Group>

        <If when={IS_WINDOWS}>
          <Startup />
        </If>

        <Group>
          <Row label={t("settings.sync")} value={snapshot().revision > 0 ? `#${snapshot().revision}` : null}>
            <Pill testID="settings-sync" label={t("settings.syncNow")} onPress={() => void sync()} disabled={!signedIn() || busy()} busy={busy()} />
          </Row>
        </Group>

        <Group>
          <Row label={t("settings.version")} value={currentVersion()}>
            <Pill testID="update-action" label={view().action} accent={view().accent} onPress={view().run} disabled={view().disabled} busy={view().busy} />
          </Row>
          <If when={view().status}>
            <View testID="update-status" class="gap-1 px-3 py-2.5 border-t border-white/10" accessibilityLiveRegion="polite">
              <Text class={`text-[12px] ${view().tone === "bad" ? "text-[#FF8A80]" : view().tone === "good" ? "text-[#5FD98A]" : "text-white/90"}`}>
                {view().status}
              </Text>
              <If when={view().detail}>
                <Text class="text-[11px] leading-4 text-[rgba(235,235,245,0.56)] line-clamp-4">{view().detail}</Text>
              </If>
              <If when={view().progress !== null}>
                <Progress
                  accessibilityLabel={t("update.progress")}
                  value={view().progress ?? 0}
                  class="mt-1"
                  trackClass="h-[5px] rounded-full bg-white/10 overflow-hidden"
                  indicatorClass="h-full rounded-full bg-[#FF5A36]"
                />
              </If>
            </View>
          </If>
        </Group>

        <Group>
          <Button
            testID="settings-logout"
            accessibilityLabel={t("settings.logout")}
            disabled={!signedIn() || busy()}
            onPress={() => confirming.set(true)}
            class="min-h-[42px] items-center justify-center hover:bg-[#FF453A]/10 active:bg-[#FF453A]/15 disabled:opacity-40 focus-visible:ring-2 focus-visible:ring-[#FF453A]/50"
          >
            <Text class="text-[13px] font-medium text-[#FF453A]">{t("settings.logout")}</Text>
          </Button>
        </Group>
      </Scroll>

      <If when={confirming()}>
        <View class="absolute inset-0 items-center justify-center bg-black/30">
          <View role="alertdialog" accessibilityLabel={t("settings.logout")} class="w-[260px] rounded-[14px] px-[18px] pt-5 pb-3.5 items-center bg-[rgba(40,38,44,0.95)] border border-white/15 shadow-xl">
            <Text testID="logout-question" class="text-[14px] font-semibold text-white/90 mb-1">{t("settings.logoutQuestion")}</Text>
            <Text class="text-[11px] text-center text-[rgba(235,235,245,0.56)] mb-3.5">{t("settings.logoutBody")}</Text>
            <View class="flex-row gap-2 self-stretch">
              <Button
                testID="settings-logout-cancel"
                accessibilityLabel={t("settings.cancel")}
                onPress={() => confirming.set(false)}
                class="flex-1 h-7 rounded-lg items-center justify-center bg-white/[0.16] hover:bg-white/20 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/60"
              >
                <Text class="text-[13px] text-white">{t("settings.cancel")}</Text>
              </Button>
              <Button
                testID="settings-logout-confirm"
                accessibilityLabel={t("settings.logoutConfirm")}
                disabled={busy()}
                busy={busy()}
                onPress={() => {
                  confirming.set(false);
                  void logout();
                }}
                class="flex-1 h-7 rounded-lg items-center justify-center bg-[#FF453A] hover:opacity-90 disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-white/60"
              >
                <Text class="text-[13px] text-white">{t("settings.logout")}</Text>
              </Button>
            </View>
          </View>
        </View>
      </If>
    </View>
  );
}

/** Windows: start with Windows (the system's own setting, read again each time the page shows) and restoring the connection. */
function Startup() {
  const problem = signal<string | null>(null);
  void readLaunchAtLogin();
  return (
    <Group testID="settings-startup">
      <Row label={t("settings.launchAtLogin")}>
        <Toggle
          testID="settings-launch-at-login"
          label={t("settings.launchAtLogin")}
          checked={launchAtLoginOn() === true}
          disabled={launchAtLoginOn() === null}
          onChange={(next) => {
            problem.set(null);
            void setLaunchAtLogin(next).then((message) => problem.set(message === null ? null : t("settings.launchAtLoginFailed", { message })));
          }}
        />
      </Row>
      <If when={problem()}>
        <Text testID="settings-launch-error" role="alert" class="px-3 pb-2 -mt-1 text-[11px] leading-4 text-[#FF8A80]">
          {problem()}
        </Text>
      </If>
      <Row first={false} label={t("settings.restoreConnection")}>
        <Toggle testID="settings-restore" label={t("settings.restoreConnection")} checked={restoreConnectionOn()} onChange={setRestoreConnection} />
      </Row>
      <Text class="px-3 pb-2.5 -mt-1.5 text-[11px] leading-4 text-[rgba(235,235,245,0.56)]">{t("settings.restoreConnectionHint")}</Text>
    </Group>
  );
}

function Toggle(props: { testID: string; label: string; checked: boolean; disabled?: boolean; onChange: (next: boolean) => void }) {
  return (
    <Switch
      testID={props.testID}
      accessibilityLabel={props.label}
      checked={props.checked}
      disabled={props.disabled}
      onChange={(event) => props.onChange(event.checked)}
      trackClass="h-[22px] w-[38px] flex-row items-center rounded-full p-0.5 disabled:opacity-40 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/60"
      trackStyle={{ backgroundColor: props.checked ? "#FF5A36" : "rgba(255,255,255,0.18)" }}
      thumbClass="h-[18px] w-[18px] rounded-full bg-white checked:translate-x-4"
    />
  );
}
