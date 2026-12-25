// 设置 on a phone: the account, the service and its key, configuration sync, the language, where engine resources come from, the privacy notice
// (the public PRIVACY.md, opened in the browser), the version, and signing out. Changing the service, the language and the
// engine resources (each one row with the current choice, opening the list) are pages of their own.
// Updates: on Android, a section of its own (`./UpdateSection`); the App Store and TestFlight update the iPhone and iPad.

import { effect, signal, Text, untracked, View } from "nsh";
import { AlertDialog } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, dismissError, logout, resetServer, snapshot, sync } from "../client";
import { engineResourceName, engineResourceSource, readEngineResourceSource } from "../engineResource";
import { languageName, languagePreference } from "../language";
import { productInfo } from "../discovery";
import { displayUrl, fingerprint } from "../setupLink";
import { androidUpdatesAvailable } from "./capability";
import { openNotice } from "./Privacy";
import { Icon, Lucide } from "../ui/icons/Icon";
import { Avatar, Banner, Caption, Page, PrimaryButton, Row, Section } from "./parts";
import { confirmTrust, resolveService, useService, verdict } from "./service";
import { ServiceFields, serviceForm } from "./ServiceFields";
import { stacks, tab } from "./state";
import { palette, SPACE, TYPE } from "./theme";
import { NotificationSection } from "./NotificationSection";
import { UpdateSection } from "./UpdateSection";

/** The product's version and build; `null` while unknown or where native cannot say. */
const product = signal<{ version: string; build: string } | null>(null);
let loadingProduct = false;
let productRevisited = false;

/** Coalesce visits during a read into one retry if it fails while Settings is still visible. */
function readProduct(): void {
  if (untracked(product) !== null) return;
  if (loadingProduct) {
    productRevisited = true;
    return;
  }
  productRevisited = false;
  loadingProduct = true;
  productInfo()
    .then(
      (p) => product.set(p),
      () => {},
    )
    .finally(() => {
      loadingProduct = false;
      if (productRevisited && untracked(tab) === "settings") readProduct();
    });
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
  // Asked for when the tab is shown (and again on a later visit while it is still unknown), not at sign-in.
  effect(() => {
    if (tab() !== "settings") return;
    untracked(readProduct);
    untracked(() => void readEngineResourceSource());
  });
  const signedIn = () => snapshot().account !== null;
  // The browser could not open the notice: its address is shown to copy.
  const noticeFailed = signal(false);
  const initial = () => Array.from(snapshot().account ?? "?")[0]?.toUpperCase() ?? "?";
  const engineResource = () => {
    const id = engineResourceSource();
    return id ? engineResourceName(id) : "—";
  };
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
          class="flex-row items-center min-h-[64px]"
          style={{ gap: SPACE.control, paddingLeft: SPACE.card, paddingRight: SPACE.card }}
        >
          <Avatar initial={initial()} />
          <Text class={`flex-1 min-w-0 ${TYPE.headline} line-clamp-1 text-foreground`}>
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

      <Section>
        <Row
          first
          chevron
          label={t("mobile.settings.language")}
          value={languageName(languagePreference())}
          accessibilityLabel={`${t("mobile.settings.language")}, ${languageName(languagePreference())}`}
          testID="settings-language"
          onPress={() => stacks.settings.push({ page: "language" })}
        />
        <Row
          first={false}
          chevron
          label={t("engineResources.title")}
          value={engineResource()}
          accessibilityLabel={`${t("engineResources.title")}, ${engineResource()}`}
          testID="settings-engine-resources"
          onPress={() => stacks.settings.push({ page: "engine-resources" })}
        />
      </Section>

      <NotificationSection />

      <If when={androidUpdatesAvailable()}>
        <UpdateSection />
      </If>

      <Section title={t("mobile.settings.about")}>
        <Row
          first
          label={t("mobile.settings.privacy")}
          accessibilityLabel={`${t("mobile.settings.privacy")}, ${t("mobile.privacy.linkHint")}`}
          testID="settings-privacy"
          onPress={() => void openNotice().then((opened) => noticeFailed.set(!opened))}
        >
          {/* Opens outside the app: drawn, not the `↗` character, so it keeps its size and color with any font. */}
          <Icon icon={Lucide.ArrowUpRight} size={17} color={() => palette().muted} testID="settings-privacy-icon" />
        </Row>
        <If when={noticeFailed()}>
          <View style={{ paddingBottom: SPACE.control }}>
            <Caption size="footnote" selectable testID="settings-privacy-url">
              {t("mobile.privacy.url")}
            </Caption>
          </View>
        </If>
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
        <Row first label={displayUrl(snapshot().serverUrl) || "—"} value={fingerprint(snapshot().serverKey)} mono stacked testID="service-current" />
      </Section>
      <ServiceFields form={form} disabled={working()} onSubmit={() => void submit()} testPrefix="service" />
      <If when={form.problem()?.() ?? snapshot().error}>{(m) => <Banner testID="service-error" message={m()} />}</If>
      <PrimaryButton testID="service-continue" label={t("mobile.service.continue")} busy={working()} disabled={working() || busy()} onPress={() => void submit()} />
    </Page>
  );
}
