// Settings: the account and its service, configuration sync, the version and its updates, and signing out.
// On Windows also the startup choices (start with Windows, restore the connection), both off until chosen.

import { fontScale, Scroll, Text, View, signal } from "nsh";
import { Progress } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, dismissError, logout, snapshot, sync } from "./client";
import { chooseEngineResourceSource, ENGINE_RESOURCE_SOURCES, engineResourceError, engineResourceName, engineResourceSaving, engineResourceSource, readEngineResourceSource, type EngineResourceSource } from "./engineResource";
import { formatBytes } from "./format";
import { Group, Pill } from "./settingsParts";
import { checkUpdate, currentVersion, downloadFoundUpdate, installDownloadedUpdate, updateErrorText, updateState, type UpdateState } from "./update";
import { askReset, displayUrl, fingerprint, openSetup } from "./setup";
import { ConfirmDialog, DialogText } from "./ui/controls/Dialog";
import { Row, STACK_SCALE } from "./ui/controls/Row";
import { Segmented } from "./ui/controls/Segmented";
import { Switch } from "./ui/controls/Switch";
import { LanguagePicker } from "./ui/LanguagePicker";
import { FONT_SIZE, HAIRLINE, LEADING, RADIUS, SPACE } from "./ui/tokens";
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
  const stacked = () => fontScale() > STACK_SCALE;
  const signedIn = () => snapshot().account !== null;
  const initial = () => Array.from(snapshot().account ?? "?")[0]?.toUpperCase() ?? "?";

  return (
    <View class="flex-1">
      <Scroll class="flex-1" contentClass="pt-1" contentStyle={{ gap: SPACE.control, paddingLeft: SPACE.page, paddingRight: SPACE.page, paddingBottom: SPACE.page }}>
        <If when={snapshot().error}>
          <View testID="settings-error" role="alert" class="flex-row items-center gap-3 border border-destructive/40 bg-destructive/10 px-3 py-2.5" style={{ borderRadius: RADIUS.control }}>
            <Text class="flex-1 text-destructive" style={{ fontSize: FONT_SIZE.footnote, lineHeight: LEADING.footnote }}>{snapshot().error}</Text>
            <Pill testID="settings-error-dismiss" label={t("settings.dismiss")} onPress={dismissError} />
          </View>
        </If>

        <Group>
          <View
            testID="settings-account"
            class="flex-row items-center px-3 min-h-[56px]"
            style={{ gap: SPACE.control }}
            accessible
            accessibilityLabel={t("settings.accountLabel", { account: snapshot().account ?? t("settings.signedOut") })}
          >
            <View class="w-8 h-8 rounded-full items-center justify-center bg-brand">
              <Text class="font-semibold text-primary-foreground" style={{ fontSize: FONT_SIZE.value }}>{initial()}</Text>
            </View>
            <Text class="flex-1 min-w-0 font-medium text-glass-ink line-clamp-1" style={{ fontSize: FONT_SIZE.notice }}>
              {snapshot().account ?? t("settings.signedOut")}
            </Text>
          </View>
        </Group>

        <Group testID="settings-service">
          <Row first surface="glass" stacked={stacked()} label={t("service.label")} value={snapshot().configured ? null : t("status.unconfigured")}>
            <Pill testID="service-change" label={snapshot().configured ? t("service.change") : t("service.setUp")} onPress={openSetup} disabled={busy()} />
          </Row>
          <If when={snapshot().serverUrl}>
            {(url) => (
              <View testID="service-detail" selectable class="px-3 pb-2.5 -mt-1.5 gap-0.5">
                <Text testID="service-url" class="text-glass-ink line-clamp-2" style={{ fontSize: FONT_SIZE.footnote }}>{displayUrl(url())}</Text>
                <If when={fingerprint(snapshot().serverKey)}>
                  {(fp) => (
                    <Text testID="service-fingerprint" class="font-mono text-glass-muted" style={{ fontSize: FONT_SIZE.micro }}>
                      {t("service.fingerprintValue", { value: fp() })}
                    </Text>
                  )}
                </If>
              </View>
            )}
          </If>
          <If when={snapshot().hasDefaultServer && snapshot().isCustomServer}>
            <Row surface="glass" label={t("service.custom")}>
              <Pill testID="service-reset" label={t("service.useDefault")} onPress={askReset} disabled={busy()} />
            </Row>
          </If>
        </Group>

        <Group testID="settings-language">
          <View class="px-3 py-2.5" style={{ gap: SPACE.compact }}>
            <Text class="text-glass-ink line-clamp-1" style={{ fontSize: FONT_SIZE.caption }}>{t("lang.label")}</Text>
            <LanguagePicker wide />
          </View>
        </Group>

        <EngineResources />

        <If when={IS_WINDOWS}>
          <Startup />
        </If>

        <Group>
          <Row first surface="glass" mono stacked={stacked()} label={t("settings.sync")} value={snapshot().revision > 0 ? `#${snapshot().revision}` : null}>
            <Pill testID="settings-sync" label={t("settings.syncNow")} onPress={() => void sync()} disabled={!signedIn() || busy()} busy={busy()} />
          </Row>
        </Group>

        <Group>
          <Row first surface="glass" mono stacked={stacked()} label={t("settings.version")} value={currentVersion()}>
            <Pill testID="update-action" label={view().action} accent={view().accent} onPress={view().run} disabled={view().disabled} busy={view().busy} />
          </Row>
          <If when={view().status}>
            <View testID="update-status" class="px-3 py-2.5 gap-1 border-glass-line" style={{ borderTopWidth: HAIRLINE }} accessibilityLiveRegion="polite">
              <Text class={view().tone === "bad" ? "text-destructive" : view().tone === "good" ? "text-success" : "text-glass-ink"} style={{ fontSize: FONT_SIZE.footnote }}>
                {view().status}
              </Text>
              <If when={view().detail}>
                <Text class="text-glass-muted line-clamp-4" style={{ fontSize: FONT_SIZE.micro, lineHeight: LEADING.footnote }}>{view().detail}</Text>
              </If>
              <If when={view().progress !== null}>
                <Progress
                  accessibilityLabel={t("update.progress")}
                  value={view().progress ?? 0}
                  class="mt-1"
                  trackClass="h-[5px] rounded-full bg-glass-well overflow-hidden"
                  indicatorClass="h-full rounded-full bg-brand"
                />
              </If>
            </View>
          </If>
        </Group>

        <Group>
          <Row
            first
            surface="glass"
            testID="settings-logout"
            tone="danger"
            label={t("settings.logout")}
            accessibilityLabel={t("settings.logout")}
            disabled={!signedIn() || busy()}
            onPress={() => confirming.set(true)}
          />
        </Group>
      </Scroll>

      <ConfirmDialog
        testID="settings-logout-dialog"
        open={confirming()}
        title={t("settings.logoutQuestion")}
        titleTestID="logout-question"
        size="sm"
        pending={busy()}
        cancel={{ testID: "settings-logout-cancel", label: t("settings.cancel"), onPress: () => confirming.set(false) }}
        confirm={{
          testID: "settings-logout-confirm",
          label: t("settings.logoutConfirm"),
          text: t("settings.logout"),
          tone: "danger",
          busy: busy(),
          onPress: () => {
            confirming.set(false);
            void logout();
          },
        }}
      >
        <DialogText tone="muted">{t("settings.logoutBody")}</DialogText>
      </ConfirmDialog>
    </View>
  );
}

/** Built once, as the language's options are, so a change relabels the segments without mounting them again. */
const ENGINE_RESOURCE_OPTIONS = ENGINE_RESOURCE_SOURCES.map((id) => ({
  id,
  get label() {
    return engineResourceName(id);
  },
}));

/** Where engine resources are downloaded from, chosen as the language is; read again each time the page shows. */
function EngineResources() {
  void readEngineResourceSource();
  return (
    <Group testID="settings-engine-resources">
      <View class="px-3 py-2.5" style={{ gap: SPACE.compact }}>
        <Text class="text-glass-ink line-clamp-1" style={{ fontSize: FONT_SIZE.caption }}>{t("engineResources.title")}</Text>
        <Segmented<EngineResourceSource | "">
          testID="engine-resources-picker"
          label={t("engineResources.title")}
          surface="glass"
          options={ENGINE_RESOURCE_OPTIONS}
          value={engineResourceSource() ?? ""}
          disabled={engineResourceSaving()}
          onChange={(next) => {
            if (next) void chooseEngineResourceSource(next);
          }}
        />
        <If when={engineResourceError()}>
          {(m) => (
            <Text testID="engine-resources-error" role="alert" class="text-destructive" style={{ fontSize: FONT_SIZE.micro, lineHeight: LEADING.footnote }}>
              {m()}
            </Text>
          )}
        </If>
      </View>
    </Group>
  );
}

/** Windows: start with Windows (the system's own setting, read again each time the page shows) and restoring the connection. */
function Startup() {
  const problem = signal<string | null>(null);
  void readLaunchAtLogin();
  return (
    <Group testID="settings-startup">
      <Row first surface="glass" label={t("settings.launchAtLogin")}>
        <Switch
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
        <Text testID="settings-launch-error" role="alert" class="px-3 pb-2 -mt-1 text-destructive" style={{ fontSize: FONT_SIZE.micro, lineHeight: LEADING.footnote }}>
          {problem()}
        </Text>
      </If>
      <Row surface="glass" label={t("settings.restoreConnection")}>
        <Switch testID="settings-restore" label={t("settings.restoreConnection")} checked={restoreConnectionOn()} onChange={setRestoreConnection} />
      </Row>
    </Group>
  );
}
