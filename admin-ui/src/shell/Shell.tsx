import { ErrorBoundary, For, Show, Suspense, createComputed, createEffect, createResource, createSignal, on, onCleanup, type Accessor, type Component, type Signal } from "solid-js";
import { Dynamic } from "solid-js/web";
import { Activity, LogOut, Radio, Route as RouteIcon, ScrollText, Server, SlidersHorizontal, Users } from "lucide-solid";
import type { AdminApi } from "../api/client";
import type { User } from "../api/types";
import logo from "../dingo.svg";
import type { Translator } from "../i18n";
import type { Language, PageProps, Route } from "../shared";
import { ErrorPanel, Spinner } from "./ErrorPanel";
import { LanguageButton } from "./LanguageButton";
import { PAGES } from "./pages";
import { ROUTES, canonicalizeHash, hashOf, parseRoute } from "./route";

const ICONS: Record<Route, Component<{ size?: number; "aria-hidden"?: "true" }>> = {
  overview: Activity,
  live: Radio,
  connections: RouteIcon,
  logs: ScrollText,
  users: Users,
  config: SlidersHorizontal,
  service: Server,
};

interface ShellProps {
  api: AdminApi;
  t: Translator;
  lang: Accessor<Language>;
  users: Accessor<User[]>;
  refreshUsers(): Promise<void>;
  notify(message: string, kind?: "success" | "error"): void;
  onLanguage(next: Language): void;
  onSignOut(): void;
}

/** Loads one page's code, then renders it. A crash is contained to this page. */
function PageHost(props: { route: Route; page: PageProps; t: Translator }) {
  return (
    <ErrorBoundary
      fallback={(error, reset) => {
        console.error(error);
        return <ErrorPanel title={props.t("failed")} error={error} action={props.t("retry")} onAction={reset} />;
      }}
    >
      <Loaded {...props} />
    </ErrorBoundary>
  );
}

function Loaded(props: { route: Route; page: PageProps; t: Translator }) {
  const [component] = createResource(() => PAGES[props.route]());
  return (
    <Suspense fallback={<Spinner label={props.t("loading")} />}>
      <Show when={component()}>{(page) => <Dynamic component={page()} {...props.page} />}</Show>
    </Suspense>
  );
}

export function Shell(props: ShellProps) {
  const initial = parseRoute(location.hash);
  const [route, setRoute] = createSignal<Route>(initial);
  // Pages stay mounted once visited so their state (filters, drafts, scroll) survives navigation.
  const [visited, setVisited] = createSignal<Route[]>([initial]);
  const params = new Map<Route, Signal<Record<string, string>>>(ROUTES.map((name) => [name, createSignal<Record<string, string>>({})]));
  const scroll = new Map<Route, number>();
  let main!: HTMLElement;

  const show = (next: Route) => {
    setVisited((list) => (list.includes(next) ? list : [...list, next]));
    setRoute(next);
  };

  // Filters and similar context travel in memory, never in the address.
  const go: PageProps["go"] = (next, values) => {
    params.get(next)![1]({ ...values });
    show(next);
    if (location.hash !== hashOf(next)) location.hash = hashOf(next);
  };

  canonicalizeHash(initial);
  const onHash = () => {
    const next = parseRoute(location.hash);
    canonicalizeHash(next);
    show(next);
  };
  addEventListener("hashchange", onHash);
  onCleanup(() => removeEventListener("hashchange", onHash));

  // Remember where the outgoing page was scrolled before it is hidden, restore the incoming one.
  createComputed(on(route, (_next, previous) => {
    if (previous && main) scroll.set(previous, main.scrollTop);
  }));
  let shown = initial;
  createEffect(() => {
    const next = route();
    if (next === shown) return;
    shown = next;
    main.scrollTop = scroll.get(next) ?? 0;
    main.focus({ preventScroll: true });
  });

  createEffect(() => {
    document.title = `${props.t(route())} · ${props.t("title")}`;
  });

  const pageProps = (name: Route): PageProps => ({
    api: props.api,
    lang: props.lang,
    users: props.users,
    active: () => route() === name,
    params: params.get(name)![0],
    refreshUsers: props.refreshUsers,
    notify: props.notify,
    go,
  });

  return (
    <div class="app">
      <nav class="side" aria-label={props.t("navMain")}>
        <div class="brand">
          <img src={logo} alt="" width="36" height="36" />
          <b class="label">Dingo</b>
        </div>
        <ul class="nav">
          <For each={ROUTES}>
            {(name) => {
              const Icon = ICONS[name];
              return (
                <li>
                  <a href={hashOf(name)} title={props.t(name)} aria-current={route() === name ? "page" : undefined}>
                    <Icon size={16} aria-hidden="true" />
                    <span class="label">{props.t(name)}</span>
                  </a>
                </li>
              );
            }}
          </For>
        </ul>
        <span class="spacer" />
        <LanguageButton class="nav-button" lang={props.lang} t={props.t} onChange={props.onLanguage} />
        <button type="button" class="nav-button" data-logout title={props.t("signOut")} onClick={() => props.onSignOut()}>
          <LogOut size={16} aria-hidden="true" />
          <span class="label">{props.t("signOut")}</span>
        </button>
      </nav>
      <main class="main" id="main" tabindex="-1" ref={main}>
        <For each={visited()}>
          {(name) => (
            <div class="view" data-page={name} hidden={route() !== name}>
              <PageHost route={name} page={pageProps(name)} t={props.t} />
            </div>
          )}
        </For>
      </main>
    </div>
  );
}
