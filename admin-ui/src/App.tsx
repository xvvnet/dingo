import { Match, Switch, createEffect, createRenderEffect, createSignal, onMount } from "solid-js";
import { LANGUAGE_TAGS, createTranslator, detectLanguage } from "./i18n";
import type { Language } from "./shared";
import { ErrorPanel, Spinner } from "./shell/ErrorPanel";
import { Login } from "./shell/Login";
import { Shell } from "./shell/Shell";
import { createSession } from "./shell/session";
import { writeLanguage } from "./shell/storage";
import { ToastRegion, createToasts } from "./shell/toast";

export function App() {
  const [lang, setLang] = createSignal<Language>(detectLanguage());
  const t = createTranslator(lang);
  const toasts = createToasts();
  const session = createSession({ lang, t, notify: toasts.notify, onEnd: toasts.clear });

  // Changing language only flips this signal: nothing below is remounted, so page state survives.
  const changeLanguage = (next: Language) => {
    setLang(next);
    writeLanguage(next);
  };

  createRenderEffect(() => {
    document.documentElement.lang = LANGUAGE_TAGS[lang()];
  });
  // The signed-in shell titles the page itself.
  createEffect(() => {
    if (!session.api()) document.title = t("title");
  });
  onMount(session.boot);

  return (
    <>
      <Switch>
        <Match when={session.api()} keyed>
          {(api) => (
            <Shell
              api={api}
              t={t}
              lang={lang}
              users={session.users}
              refreshUsers={session.refreshUsers}
              notify={toasts.notify}
              onLanguage={changeLanguage}
              onSignOut={session.signOut}
            />
          )}
        </Match>
        <Match when={session.stage() === "boot"}>
          <main class="screen">
            <Spinner label={t("loading")} />
          </main>
        </Match>
        <Match when={session.stage() === "bootError"}>
          <main class="screen">
            <ErrorPanel
              title={t("failed")}
              error={session.bootError()}
              action={t("retry")}
              onAction={session.retryBoot}
              secondary={{ label: t("signOut"), onAction: session.signOut }}
            />
          </main>
        </Match>
        <Match when={true}>
          <Login
            t={t}
            lang={lang}
            notice={session.notice}
            busy={session.busy}
            onSubmit={session.signIn}
            onNotice={session.setNotice}
            onLanguage={changeLanguage}
          />
        </Match>
      </Switch>
      <ToastRegion toasts={toasts} t={t} />
    </>
  );
}
