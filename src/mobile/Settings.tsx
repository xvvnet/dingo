// 设置 on a phone: the account, the service and its key, configuration sync, the language, what is sent,
// the version, and signing out. Changing the service and the privacy notes are pages of their own.
// No updates here: the App Store and TestFlight update the app.

import { effect, signal, Text, untracked, View } from "nsh";
import { AlertDialog } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, dismissError, logout, resetServer, snapshot, sync } from "../client";
import { productInfo } from "../discovery";
import { displayUrl, fingerprint } from "../setup";
import { LanguageChoice } from "./LanguageChoice";
import { Banner, Page, PrimaryButton, PrivacyLink, Row, Section } from "./parts";
import { confirmTrust, resolveService, useService, verdict } from "./service";
import { ServiceFields, serviceForm } from "./ServiceFields";
import { stacks, tab } from "./state";
import { palette } from "./theme";

/** The product's version and build, read once; `null` while unknown or where native cannot say. */
const product = signal<{ version: string; build: string } | null>(null);
let asked = false;
function readProduct(): void {
  if (asked) return;
  asked = true;
  productInfo().then(
    (p) => product.set(p),
    () => {},
  );
}

async function ask(title: string, description: string, confirm: string, destructive: boolean): Promise<boolean> {
  try {
    const r = await AlertDialog.show({
      title,
      description,
      actions: [
        { id: "cancel", label: t("mobile.settings.cancel"), role: "cancel" },
        { id: "ok", label: confirm, role: destructive ? "destructive" : "default" },
      ],
    });
    return r.action === "ok";
  } catch {
    return false;
  }
}

export function SettingsHome() {
  // Asked for once the tab is first shown, not at sign-in.
  effect(() => {
    if (tab() === "settings") untracked(readProduct);
  });
  const signedIn = () => snapshot().account !== null;
  const initial = () => Array.from(snapshot().account ?? "?")[0]?.toUpperCase() ?? "?";
  const version = () => {
    const p = product();
    return p ? t("mobile.settings.versionValue", { version: p.version, build: p.build }) : "—";
  };

  const signOut = async () => {
    if (await ask(t("mobile.settings.logoutQuestion"), t("mobile.settings.logoutBody"), t("mobile.settings.logout"), true)) await logout();
  };
  const useDefault = async () => {
    if (await ask(t("mobile.settings.resetTitle"), t("mobile.trust.switchNote"), t("mobile.settings.resetConfirm"), false)) await resetServer();
  };

  return (
    <Page testID="mobile-settings">
      <If when={snapshot().error}>
        {(m) => <Banner testID="settings-error" message={m()} dismissLabel={t("mobile.overview.dismiss")} onDismiss={dismissError} />}
      </If>

      <Section title={t("mobile.settings.account")}>
        <View
          testID="settings-account"
          accessible
          accessibilityLabel={snapshot().account ?? t("mobile.settings.signedOut")}
          class="flex-row items-center gap-3 px-4 min-h-[64px]"
        >
          <View class="w-10 h-10 rounded-full items-center justify-center bg-[#FF5A36]">
            <Text class="text-[17px] font-semibold text-white">{initial()}</Text>
          </View>
          <Text class="flex-1 min-w-0 text-[17px] line-clamp-1" style={{ color: palette().ink }}>
            {snapshot().account ?? t("mobile.settings.signedOut")}
          </Text>
        </View>
      </Section>

      <Section title={t("mobile.settings.service")} testID="settings-service">
        <Row first label={displayUrl(snapshot().serverUrl) || "—"} testID="service-url" />
        <If when={fingerprint(snapshot().serverKey)}>
          {(fp) => <Row first={false} label={t("mobile.settings.fingerprint")} value={fp()} mono testID="service-fingerprint" />}
        </If>
        <Row first={false} chevron tone="accent" label={t("mobile.settings.change")} testID="service-change" disabled={busy()} onPress={() => stacks.settings.push({ page: "service" })} />
        <If when={snapshot().hasDefaultServer && snapshot().isCustomServer}>
          <Row first={false} tone="accent" label={t("mobile.settings.useDefault")} testID="service-reset" disabled={busy()} onPress={() => void useDefault()} />
        </If>
      </Section>

      <Section title={t("mobile.settings.config")}>
        <Row first label={t("mobile.settings.revision")} value={snapshot().revision > 0 ? `#${snapshot().revision}` : "—"} testID="settings-revision" />
        <Row first={false} tone="accent" label={t("mobile.settings.syncNow")} testID="settings-sync" disabled={!signedIn() || busy()} onPress={() => void sync()} />
      </Section>

      <Section title={t("mobile.settings.language")} testID="settings-language">
        <View class="p-3">
          <LanguageChoice />
        </View>
      </Section>

      <Section title={t("mobile.settings.about")}>
        <Row first chevron label={t("mobile.settings.privacy")} testID="settings-privacy" onPress={() => stacks.settings.push({ page: "privacy" })} />
        <Row first={false} label={t("mobile.settings.version")} value={version()} testID="settings-version" />
      </Section>

      <Section>
        <Row first tone="danger" label={t("mobile.settings.logout")} testID="settings-logout" disabled={!signedIn() || busy()} onPress={() => void signOut()} />
      </Section>
    </Page>
  );
}

/** Choosing another service while signed in: checked, confirmed with its fingerprint, then saved (which signs out). */
export function ServicePage() {
  const form = serviceForm();
  const working = signal(false);

  const submit = async () => {
    if (untracked(working) || untracked(busy)) return;
    form.problem.set(null);
    dismissError();
    working.set(true);
    try {
      const r = await resolveService(untracked(form.address), untracked(form.key));
      if ("problem" in r) {
        form.problem.set(r.problem);
        return;
      }
      if (verdict(r.server) === "same") {
        form.problem.set(() => t("mobile.service.same"));
        return;
      }
      if (!(await confirmTrust(r.server, untracked(snapshot).account !== null))) return;
      if (await useService(r.server)) stacks.settings.popToRoot();
      else if (!untracked(snapshot).error) form.problem.set(() => t("mobile.err.setServer"));
    } finally {
      working.set(false);
    }
  };

  return (
    <Page testID="mobile-service">
      <Section title={t("mobile.service.current")}>
        <Row first label={displayUrl(snapshot().serverUrl) || "—"} value={fingerprint(snapshot().serverKey)} mono testID="service-current" />
      </Section>
      <View class="gap-2">
        <Text class="px-4 text-[13px] leading-[18px]" style={{ color: palette().muted }}>
          {t("mobile.service.help")}
        </Text>
        <ServiceFields form={form} disabled={working()} testPrefix="service" />
      </View>
      <If when={form.problem()?.() ?? snapshot().error}>{(m) => <Banner testID="service-error" message={m()} />}</If>
      <PrimaryButton testID="service-continue" label={t("mobile.service.continue")} busy={working()} disabled={working() || busy()} onPress={() => void submit()} />
    </Page>
  );
}

/** What signing in and staying connected send, and what they never do. */
export function PrivacyPage() {
  return (
    <Page testID="mobile-privacy">
      <Section title={t("mobile.privacy.sent")}>
        <Text testID="privacy-sent" class="px-4 py-3 text-[15px] leading-[21px]" style={{ color: palette().ink }}>
          {t("mobile.privacy.sentBody")}
        </Text>
      </Section>
      <Section title={t("mobile.privacy.notSent")}>
        <Text testID="privacy-not-sent" class="px-4 py-3 text-[15px] leading-[21px]" style={{ color: palette().ink }}>
          {t("mobile.privacy.notSentBody")}
        </Text>
      </Section>
      <Section title={t("mobile.privacy.local")}>
        <Text testID="privacy-local" class="px-4 py-3 text-[15px] leading-[21px]" style={{ color: palette().ink }}>
          {t("mobile.privacy.localBody")}
        </Text>
      </Section>
      <Section title={t("mobile.privacy.network")}>
        <Text testID="privacy-network" class="px-4 py-3 text-[15px] leading-[21px]" style={{ color: palette().ink }}>
          {t("mobile.privacy.networkBody")}
        </Text>
      </Section>
      <PrivacyLink testID="privacy-link" />
    </Page>
  );
}
