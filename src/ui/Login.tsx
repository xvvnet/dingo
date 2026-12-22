import { computed, openUrl, signal, Text, untracked, View, type InputRef } from "nsh";
import { Button as Link } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, dismissError, login, snapshot } from "../client";
import { displayUrl, openSetup } from "../setup";
import { Button } from "./controls/Button";
import { TextInput } from "./controls/TextInput";
import { DingoMark } from "./glyphs";
import { LanguagePicker } from "./LanguagePicker";
import { RING } from "./controls/base";
import { FONT_SIZE, SPACE } from "./tokens";

function PrivacyLink() {
  const failed = signal(false);
  const open = async () => {
    try {
      const { opened } = await openUrl(t("login.privacyUrl"));
      failed.set(!opened);
    } catch {
      failed.set(true);
    }
  };

  return (
    <View class="items-center">
      <Link
        testID="login-privacy-link"
        role="link"
        accessibilityLabel={t("login.privacy")}
        accessibilityHint={t("login.privacyHint")}
        onPress={() => void open()}
        class={`justify-center min-h-[24px] px-2 hover:opacity-90 active:opacity-70 ${RING}`}
      >
        <Text class="text-glass-muted underline" style={{ fontSize: FONT_SIZE.footnote }}>{t("login.privacy")}</Text>
      </Link>
      <If when={failed()}>
        <View selectable class="max-w-full">
          <Text testID="login-privacy-link-url" role="alert" class="text-center text-glass-muted" style={{ fontSize: FONT_SIZE.micro }}>
            {t("login.privacyUrl")}
          </Text>
        </View>
      </If>
    </View>
  );
}

/** Email and password, for the service named under the mark (which the user can change before signing in). */
export function Login() {
  const email = signal("");
  const password = signal("");
  const working = computed(() => busy());
  let emailInput: InputRef | null = null;
  let passwordInput: InputRef | null = null;

  const submit = async () => {
    if (untracked(working)) return;
    // Return in either field comes here: when one is still empty, the focus goes to it (login says why it did not go).
    if (untracked(email).trim() === "") emailInput?.focus();
    else if (untracked(password) === "") passwordInput?.focus();
    await login(untracked(email).trim(), untracked(password));
    if (untracked(snapshot).account) password.set("");
  };

  return (
    <View class="flex-1 justify-center px-8 pb-8">
      <View class="items-center" style={{ marginBottom: SPACE.page, gap: SPACE.compact }}>
        <DingoMark size={60} />
        <Text role="header" class="font-semibold text-glass-ink" style={{ fontSize: FONT_SIZE.headline, letterSpacing: -0.2 }}>
          Dingo
        </Text>
        <If when={snapshot().serverUrl}>
          {(url) => (
            <View class="items-center max-w-full">
              <Text class="text-glass-muted line-clamp-1" style={{ fontSize: FONT_SIZE.footnote }}>{displayUrl(url())}</Text>
              <Button
                testID="login-server"
                label={t("service.change")}
                accessibilityLabel={t("service.changeLabel", { server: displayUrl(url()) })}
                variant="text"
                size="compact"
                surface="glass"
                disabled={working()}
                onPress={openSetup}
              />
            </View>
          )}
        </If>
      </View>

      <View style={{ gap: SPACE.compact }}>
        <TextInput
          testID="login-email"
          label={t("login.email")}
          placeholder={t("login.email")}
          surface="glass"
          kind="email"
          value={email()}
          onChange={(value) => {
            email.set(value);
            dismissError();
          }}
          ref={(r: InputRef) => (emailInput = r)}
          // Return on the email moves to the password, which is what submits.
          onSubmit={() => passwordInput?.focus()}
          returnKey="next"
          autoFocus
          disabled={working()}
        />
        <TextInput
          testID="login-password"
          label={t("login.password")}
          placeholder={t("login.password")}
          surface="glass"
          kind="password"
          value={password()}
          onChange={(value) => {
            password.set(value);
            dismissError();
          }}
          ref={(r: InputRef) => (passwordInput = r)}
          onSubmit={() => void submit()}
          disabled={working()}
        />
        <If when={snapshot().error}>
          {(message) => (
            <Text testID="login-error" role="alert" accessibilityLiveRegion="assertive" class="text-destructive px-0.5" style={{ fontSize: FONT_SIZE.footnote }}>
              {message()}
            </Text>
          )}
        </If>
        <Button
          testID="login-submit"
          label={working() ? t("login.submitting") : t("login.submit")}
          accessibilityLabel={t("login.submit")}
          loading={working()}
          disabled={working()}
          onPress={() => void submit()}
          class="mt-1.5"
        />
        <PrivacyLink />
        <LanguagePicker />
      </View>
    </View>
  );
}
