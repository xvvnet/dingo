// 设置 › Updates, Android only: check by hand, say yes to a download, follow it, say yes to the install. The system's
// installer asks for the last consent itself. Everything runs in native (`./androidUpdate`); a step is only ever the
// user's, so nothing is downloaded or installed unasked.

import { effect, lifecycle, untracked, View } from "nsh";
import { AlertDialog } from "nsh/base";
import { t } from "nsh/i18n";
import { formatBytes } from "../format";
import {
  androidUpdate,
  androidUpdateErrorText,
  androidUpdateStepping,
  followAndroidUpdate,
  isWorking,
  refreshAndroidUpdate,
  runAndroidUpdate,
} from "./androidUpdate";
import { Row, Section } from "./parts";
import { tab } from "./state";
import { palette, RADIUS, SPACE } from "./theme";

/** Shows `question` with a cancel and a confirm button; true when the user confirmed. A dialog that cannot show is a no. */
async function confirm(title: string, description: string, label: string): Promise<boolean> {
  try {
    const r = await AlertDialog.show({
      title,
      description,
      actions: [
        { id: "cancel", label: t("mobile.settings.cancel"), role: "cancel" },
        { id: "ok", label, role: "default" },
      ],
    });
    return r.action === "ok";
  } catch {
    return false;
  }
}

/** The release notes native passed on, kept short enough for an alert. */
function notesText(notes: string | null): string {
  if (!notes) return "";
  const text = notes.length > 600 ? `${notes.slice(0, 600).trimEnd()}…` : notes;
  return `\n\n${t("mobile.update.notes", { notes: text })}`;
}

async function askDownload(): Promise<void> {
  const u = untracked(androidUpdate);
  if (u.state !== "available") return;
  const body = t("mobile.update.downloadBody", { version: u.version ?? "" }) + notesText(u.notes);
  if (await confirm(t("mobile.update.downloadAsk"), body, t("update.download"))) await runAndroidUpdate("download");
}

async function askInstall(): Promise<void> {
  if (untracked(androidUpdate).state !== "ready") return;
  if (await confirm(t("mobile.update.installAsk"), t("mobile.update.installBody"), t("mobile.update.install"))) await runAndroidUpdate("install");
}

/** Whole percent of a download, or null while the size is not known. */
function percent(received: number | null, total: number | null): number | null {
  if (received === null || total === null || total <= 0) return null;
  return Math.max(0, Math.min(100, Math.floor((received / total) * 100)));
}

export function UpdateSection() {
  // Read when Settings is shown (and when the app comes back to the front: native went on without it), then while
  // native works by itself; a stopped app asks for nothing.
  effect(() => {
    if (tab() === "settings" && lifecycle() === "active") untracked(() => void refreshAndroidUpdate());
  });
  effect(() => {
    if (lifecycle() === "background") return;
    return untracked(() => followAndroidUpdate());
  });

  const u = androidUpdate;
  const working = () => isWorking(u().state) || androidUpdateStepping();
  const percentNow = () => percent(u().received, u().total);

  const status = (): string | null => {
    const now = u();
    switch (now.state) {
      case "checking":
        return t("update.checking");
      case "current":
        return t("update.latest", { version: now.version ?? "—" });
      case "available":
        return t("update.available", { version: now.version ?? "" });
      case "downloading":
        return t("update.downloadingVersion", { version: now.version ?? "" });
      case "ready":
        return t("update.downloaded", { version: now.version ?? "" });
      case "installing":
        return t("update.installingVersion", { version: now.version ?? "" });
      default:
        return null;
    }
  };

  const progressText = () => {
    const now = u();
    const p = percentNow();
    if (p !== null) return `${p}%`;
    return now.received !== null && now.received > 0 ? formatBytes(now.received) : null;
  };

  return (
    <Section title={t("mobile.update.title")} testID="settings-update" footer={u().state === "error" ? androidUpdateErrorText(u()) : null}>
      <If when={status()}>
        {(text) => <Row first label={text()} value={u().state === "downloading" ? progressText() : null} testID="update-status" />}
      </If>

      <If when={u().state === "downloading"}>
        <View
          testID="update-progress"
          role="progressbar"
          accessibilityLabel={t("update.progress")}
          style={{ marginLeft: SPACE.card, marginRight: SPACE.card, marginBottom: SPACE.control, height: 4, borderRadius: RADIUS.pill, backgroundColor: palette().fill, overflow: "hidden" }}
        >
          <View style={{ height: 4, width: `${percentNow() ?? 0}%`, backgroundColor: palette().accent }} />
        </View>
        <Row first={false} tone="accent" label={t("mobile.update.cancelDownload")} testID="update-cancel" onPress={() => void runAndroidUpdate("cancel")} />
      </If>

      <If when={u().state === "available"}>
        <Row first={false} tone="accent" label={t("update.download")} testID="update-download" disabled={androidUpdateStepping()} onPress={() => void askDownload()} />
      </If>
      <If when={u().state === "ready"}>
        <Row first={false} tone="accent" label={t("mobile.update.install")} testID="update-install" disabled={androidUpdateStepping()} onPress={() => void askInstall()} />
      </If>
      <If when={u().state === "error"}>
        <Row first label={t("update.retry")} tone="accent" testID="update-retry" disabled={androidUpdateStepping()} onPress={() => void runAndroidUpdate("check")} />
      </If>

      <If when={u().state === "idle" || u().state === "current" || u().state === "available"}>
        <Row
          first={u().state === "idle"}
          tone="accent"
          label={t("update.check")}
          testID="update-check"
          disabled={working()}
          onPress={() => void runAndroidUpdate("check")}
        />
      </If>
    </Section>
  );
}
