// Signing in on a phone: the service (address, optional key, or a scanned or opened setup link), then email
// and password. The service is checked, and before the email and password are sent anywhere the user confirms
// (once per service) what it receives and, if the service is new, that they trust it: one alert, see Consent.
// The page itself carries no standing explanation, only a small link to the full privacy notice.

import { keyboardFrame, signal, Text, untracked, View, windowSize, type InputRef } from "nsh";
import { t } from "nsh/i18n";
import { busy, dismissError, login, snapshot } from "../client";
import { TextInput } from "../ui/controls/TextInput";
import { DingoMark } from "../ui/glyphs";
import { colors, FONT_SIZE, SPACE } from "../ui/tokens";
import { LanguageChoice } from "./LanguageChoice";
import { confirmSend, NoticeLink } from "./Consent";
import { Banner, Page, PrimaryButton } from "./parts";
import { resolveService, useService } from "./service";
import { ServiceFields, serviceForm } from "./ServiceFields";

type Stage = "idle" | "checking" | "signing";

export function Login() {
  const s = untracked(snapshot);
  const form = serviceForm(s.configured && s.serverUrl ? s.serverUrl.replace(/^https:\/\//i, "") : "");
  const email = signal("");
  const password = signal("");
  const stage = signal<Stage>("idle");
  const working = () => stage() !== "idle" || busy();
  let emailInput: InputRef | null = null;
  let passwordInput: InputRef | null = null;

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
      // The return key came from a field that may not be the one missing: bring the user to what is.
      (mail === "" ? emailInput : passwordInput)?.focus();
      return;
    }
    stage.set("checking");
    try {
      const resolved = await resolveService(untracked(form.address), untracked(form.key));
      if ("problem" in resolved) {
        form.problem.set(resolved.problem);
        return;
      }
      // Nothing of the user's leaves the device before they know what is sent and trust the service.
      if (!(await confirmSend(resolved.server))) return;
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
  // What the window leaves above the keyboard: a short one gives its room to the fields, and with only a few
  // rows left the title steps aside too (the mark stays).
  const room = () => windowSize().height - keyboardFrame().height;
  const tight = () => room() < 620;
  const squeezed = () => room() < 420;

  return (
    <Page testID="mobile-login" topInset bottomInset balanced maxWidth={480}>
      <View style={{ gap: tight() ? SPACE.control : SPACE.section }}>
        <View
          class="items-center"
          style={{ gap: tight() ? SPACE.compact : SPACE.control, paddingTop: tight() ? 0 : SPACE.section, paddingBottom: tight() ? 0 : SPACE.compact }}
        >
          <DingoMark size={tight() ? 44 : 64} />
          <If when={!squeezed()}>
            <Text role="header" class="font-bold" style={{ fontSize: tight() ? FONT_SIZE.title : FONT_SIZE.display, color: colors().ink, letterSpacing: 0.2 }}>
              {t("mobile.login.title")}
            </Text>
          </If>
        </View>

        <View style={{ gap: SPACE.control }}>
          <ServiceFields form={form} disabled={working()} onEdit={edit} onSubmit={() => emailInput?.focus()} testPrefix="login" />

          <View style={{ gap: SPACE.compact }}>
            <TextInput
              testID="login-email"
              label={t("mobile.login.email")}
              placeholder={t("mobile.login.email")}
              kind="email"
              value={email()}
              onChange={(value) => {
                email.set(value);
                edit();
              }}
              ref={(r: InputRef) => (emailInput = r)}
              // Return moves on to the password and the keyboard stays up.
              returnKey="next"
              onSubmit={() => passwordInput?.focus()}
              disabled={working()}
            />
            <TextInput
              testID="login-password"
              label={t("mobile.login.password")}
              placeholder={t("mobile.login.password")}
              kind="password"
              value={password()}
              onChange={(value) => {
                password.set(value);
                edit();
              }}
              ref={(r: InputRef) => (passwordInput = r)}
              returnKey="go"
              onSubmit={() => void submit()}
              disabled={working()}
            />
          </View>

          <If when={message()}>
            {(m) => <Banner testID="login-error" message={m()} />}
          </If>
        </View>

        <View class="gap-1">
          <PrimaryButton
            testID="login-submit"
            label={stage() === "checking" ? t("mobile.login.checking") : stage() === "signing" || busy() ? t("mobile.login.submitting") : t("mobile.login.submit")}
            busy={working()}
            disabled={working()}
            onPress={() => void submit()}
          />
          <NoticeLink testID="login-privacy-link" />
        </View>

        <LanguageChoice />
      </View>
    </Page>
  );
}
