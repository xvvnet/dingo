import { Show, createEffect, createSignal, on, onMount } from "solid-js";
import logo from "../dingo.svg";
import type { Translator } from "../i18n";
import type { Language } from "../shared";
import { LanguageButton } from "./LanguageButton";
import type { Notice } from "./session";

export function Login(props: {
  t: Translator;
  lang: () => Language;
  notice: () => Notice | null;
  busy: () => boolean;
  onSubmit(token: string): void;
  onNotice(notice: Notice | null): void;
  onLanguage(next: Language): void;
}) {
  const [token, setToken] = createSignal("");
  const [shaking, setShaking] = createSignal(false);
  let input!: HTMLInputElement;

  const message = () => {
    const notice = props.notice();
    return !notice ? "" : "key" in notice ? props.t(notice.key) : notice.text;
  };
  const retype = () => {
    setShaking(true);
    input.focus();
    input.select();
  };

  onMount(() => input.focus());

  // A rejected attempt re-enables the field; put the caret back so the token can be retyped.
  createEffect(on(props.busy, (busy, wasBusy) => {
    if (wasBusy && !busy && message()) retype();
  }));

  const submit = (event: SubmitEvent) => {
    event.preventDefault();
    if (props.busy()) return;
    const value = token().trim();
    if (!value) {
      props.onNotice({ key: "tokenEmpty" });
      retype();
      return;
    }
    props.onSubmit(value);
  };

  return (
    <main class="login">
      <form
        novalidate
        classList={{ shake: shaking() }}
        onAnimationEnd={() => setShaking(false)}
        onSubmit={submit}
        aria-busy={props.busy()}
      >
        <img class="login-logo" src={logo} alt="" width="88" height="88" />
        <h1>{props.t("title")}</h1>
        <input
          ref={input}
          name="token"
          type="password"
          value={token()}
          onInput={(event) => {
            setToken(event.currentTarget.value);
            if (props.notice()) props.onNotice(null);
          }}
          placeholder={props.t("token")}
          aria-label={props.t("token")}
          aria-invalid={message() !== ""}
          aria-describedby="login-message"
          autocomplete="current-password"
          autocapitalize="off"
          spellcheck={false}
          disabled={props.busy()}
        />
        <button type="submit" class="primary" disabled={props.busy()}>
          <Show when={props.busy()}>
            <span class="spin" aria-hidden="true" />
          </Show>
          {props.t("signIn")}
        </button>
        <p id="login-message" class="error login-message" role="alert">{message()}</p>
      </form>
      <LanguageButton class="icon-button login-lang" lang={props.lang} t={props.t} onChange={props.onLanguage} />
    </main>
  );
}
