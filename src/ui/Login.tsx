import { computed, signal, Text, untracked, View, type InputRef } from "nsh";
import { Button, Input } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, dismissError, login, snapshot } from "../client";
import { displayUrl, openSetup } from "../setup";
import { DingoMark } from "./glyphs";
import { LanguagePicker } from "./LanguagePicker";
import { FIELD } from "./Setup";

/** What signing in starts sending: said once, plainly, where the user decides (reactive: follows the language). */
export function uploadNotice(): string {
  return t("login.notice");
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
      <View class="items-center gap-2.5 mb-[18px]">
        <DingoMark size={60} />
        <Text role="header" class="text-[19px] font-semibold text-white/90" style={{ letterSpacing: -0.2 }}>
          Dingo
        </Text>
        <If when={snapshot().serverUrl}>
          {(url) => (
            <Button
              testID="login-server"
              accessibilityLabel={t("service.changeLabel", { server: displayUrl(url()) })}
              tooltip={t("service.change")}
              disabled={working()}
              onPress={openSetup}
              class="flex-row items-center gap-1.5 max-w-full px-2 py-0.5 rounded-md hover:bg-white/10 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/50"
            >
              <Text class="text-[11.5px] text-[rgba(235,235,245,0.56)] line-clamp-1 shrink">{displayUrl(url())}</Text>
              <Text class="text-[11.5px] text-[#FF8A66]">{t("service.change")}</Text>
            </Button>
          )}
        </If>
      </View>

      <View class="gap-2">
        <Input
          testID="login-email"
          accessibilityLabel={t("login.email")}
          placeholder={t("login.email")}
          value={email()}
          onChange={(e) => {
            email.set(e.value);
            dismissError();
          }}
          ref={(r: InputRef) => (emailInput = r)}
          // Return on the email moves to the password, which is what submits.
          onSubmit={() => passwordInput?.focus()}
          submitBehavior="submit"
          keyboardType="email-address"
          autoComplete="email"
          autoCapitalize="none"
          autoCorrect={false}
          autoFocus
          readonly={working()}
          class={FIELD}
        />
        <Input
          testID="login-password"
          accessibilityLabel={t("login.password")}
          placeholder={t("login.password")}
          masked
          value={password()}
          onChange={(e) => {
            password.set(e.value);
            dismissError();
          }}
          ref={(r: InputRef) => (passwordInput = r)}
          onSubmit={() => void submit()}
          autoComplete="current-password"
          readonly={working()}
          class={FIELD}
        />
        <If when={snapshot().error}>
          {(message) => (
            <Text testID="login-error" role="alert" accessibilityLiveRegion="assertive" class="text-[12px] text-[#FF8A80] px-0.5">
              {message()}
            </Text>
          )}
        </If>
        <Button
          testID="login-submit"
          accessibilityLabel={t("login.submit")}
          busy={working()}
          disabled={working()}
          onPress={() => void submit()}
          class="mt-1.5 h-9 rounded-[9px] bg-[#FF5A36] items-center justify-center shadow-sm hover:opacity-90 active:opacity-80 disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/50"
        >
          <Text class="text-[13px] font-medium text-white">{working() ? t("login.submitting") : t("login.submit")}</Text>
        </Button>
        <Text testID="login-notice" class="mt-2 w-full px-1 text-[11px] leading-4 text-center text-[rgba(235,235,245,0.5)]">
          {uploadNotice()}
        </Text>
        <LanguagePicker />
      </View>
    </View>
  );
}
