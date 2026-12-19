// Signing in on a phone: the service (address, optional key, or a scanned or opened setup link), then email
// and password. The service is checked and the user confirms trusting it before the email and password are
// sent anywhere; the notice under the button says what signing in sends.

import { signal, Text, untracked, View } from "nsh";
import { Input } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, dismissError, login, snapshot } from "../client";
import { DingoMark } from "../ui/glyphs";
import { LanguageChoice } from "./LanguageChoice";
import { Banner, Page, PrimaryButton, PrivacyLink } from "./parts";
import { confirmTrust, resolveService, useService } from "./service";
import { INPUT, ServiceFields, serviceForm } from "./ServiceFields";
import { palette } from "./theme";

type Stage = "idle" | "checking" | "signing";

export function Login() {
  const s = untracked(snapshot);
  const form = serviceForm(s.configured && s.serverUrl ? s.serverUrl.replace(/^https:\/\//i, "") : "");
  const email = signal("");
  const password = signal("");
  const stage = signal<Stage>("idle");
  const working = () => stage() !== "idle" || busy();

  const edit = () => {
    form.problem.set(null);
    dismissError();
  };

  const submit = async () => {
    if (untracked(working)) return;
    edit();
    const mail = untracked(email).trim();
    const pass = untracked(password);
    if (mail === "" || pass === "") {
      form.problem.set(() => t("mobile.err.credentials"));
      return;
    }
    stage.set("checking");
    try {
      const resolved = await resolveService(untracked(form.address), untracked(form.key));
      if ("problem" in resolved) {
        form.problem.set(resolved.problem);
        return;
      }
      // Nothing of the user's leaves the device before they trust the service.
      if (!(await confirmTrust(resolved.server))) return;
      if (!(await useService(resolved.server))) {
        if (!untracked(snapshot).error) form.problem.set(() => t("mobile.err.setServer"));
        return;
      }
      stage.set("signing");
      await login(mail, pass);
      if (untracked(snapshot).account) password.set("");
    } finally {
      stage.set("idle");
    }
  };

  const message = () => form.problem()?.() ?? snapshot().error;
  const fieldStyle = () => ({ color: palette().ink, placeholderColor: palette().faint, caretColor: palette().accent });

  return (
    <Page testID="mobile-login" topInset bottomInset>
      <View class="items-center gap-3 pt-6 pb-2">
        <DingoMark size={64} />
        <Text role="header" class="text-[28px] font-bold" style={{ color: palette().ink, letterSpacing: 0.2 }}>
          {t("mobile.login.title")}
        </Text>
      </View>

      <ServiceFields form={form} disabled={working()} onEdit={edit} testPrefix="login" />

      <View class="rounded-[12px] overflow-hidden" style={{ backgroundColor: palette().card }}>
        <View class="pl-4 pr-4">
          <Input
            testID="login-email"
            accessibilityLabel={t("mobile.login.email")}
            placeholder={t("mobile.login.email")}
            value={email()}
            onChange={(e) => {
              email.set(e.value);
              edit();
            }}
            keyboardType="email-address"
            autoComplete="email"
            autoCapitalize="none"
            autoCorrect={false}
            returnKeyType="next"
            readonly={working()}
            class={INPUT}
            style={fieldStyle()}
          />
        </View>
        <View class="ml-4 pr-4" style={{ borderTopWidth: 0.5, borderColor: palette().line }}>
          <Input
            testID="login-password"
            accessibilityLabel={t("mobile.login.password")}
            placeholder={t("mobile.login.password")}
            masked
            value={password()}
            onChange={(e) => {
              password.set(e.value);
              edit();
            }}
            onSubmit={() => void submit()}
            autoComplete="current-password"
            returnKeyType="go"
            readonly={working()}
            class={INPUT}
            style={fieldStyle()}
          />
        </View>
      </View>

      <If when={message()}>
        {(m) => <Banner testID="login-error" message={m()} />}
      </If>

      <View class="gap-3">
        <PrimaryButton
          testID="login-submit"
          label={stage() === "checking" ? t("mobile.login.checking") : stage() === "signing" || busy() ? t("mobile.login.submitting") : t("mobile.login.submit")}
          busy={working()}
          disabled={working()}
          onPress={() => void submit()}
        />
        <Text testID="login-notice" class="px-2 text-[12px] leading-[17px] text-center" style={{ color: palette().muted }}>
          {t("mobile.login.notice")}
        </Text>
        <PrivacyLink testID="login-privacy-link" />
      </View>

      <LanguageChoice />
    </Page>
  );
}
