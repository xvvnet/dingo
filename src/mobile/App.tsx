// The iPhone, iPad, Android phone and tablet client: signing in, then 概览 / 流向 / 设置 on the system's tab bar, each
// tab a native navigation stack with its detail pages. It shares the desktop's client (native is the truth, polled),
// its telemetry, waveform and heat ramp, and none of its desktop parts: no tray, windows or menus. Updates are the
// platform's: the App Store and TestFlight on iOS, and Settings' own section on Android.
//
// Full status is read every two seconds while the app is in front, at once when it comes back, and not at all in
// the background. Setup links (opened from the system or scanned) only fill in the service's fields: they are
// confirmed on the login page, or on the change-service page while signed in, never applied as they come.

import { cleanup, computed, effect, keymap, lifecycle, mount, Text, untracked, UrlScheme, View } from "nsh";
import type { JSX } from "nsh";
import { NavPage, NavStack } from "nsh/base";
import { BackHandler, Icon as TabIcon, isAvailable as tabBarAvailable, TabBar } from "nsh/mobile";
import { t } from "nsh/i18n";
import { ready, refresh, snapshot, useTraffic } from "../client";
import { initLanguage, languageReady } from "../language";
import { DingoMark } from "../ui/glyphs";
import { Lucide, svgMarkup } from "../ui/icons/Icon";
import { isAndroid } from "./capability";
import { ConnectionsPage, DayPage, FlowHome } from "./Flow";
import { Login } from "./Login";
import { Overview } from "./Overview";
import { NoticeHost, PaneContext } from "./notices";
import { readLink } from "./service";
import { EngineResourcePage } from "./EngineResource";
import { LanguagePage } from "./LanguageChoice";
import { ServicePage, SettingsHome } from "./Settings";
import { putOffer, resetNavigation, stacks, tab, tabBarInset, TABS, type TabId } from "./state";
import { Segmented } from "./parts";
import { applyMobileTheme, HAIRLINE, palette, SPACE } from "./theme";

/** How often native is read while the app is in front. */
const POLL_MS = 2000;

const TITLES: Record<TabId, () => string> = {
  overview: () => t("mobile.tab.overview"),
  flow: () => t("mobile.tab.flow"),
  settings: () => t("mobile.tab.settings"),
};
/** iOS: SF Symbols, an outline and its filled form for the selected tab. */
const SYMBOLS: Record<TabId, { icon: string; selected: string }> = {
  overview: { icon: "gauge.with.dots.needle.33percent", selected: "gauge.with.dots.needle.67percent" },
  flow: { icon: "square.grid.3x3", selected: "square.grid.3x3.fill" },
  settings: { icon: "gearshape", selected: "gearshape.fill" },
};
/**
 * Android: a `symbol` names one of the app's drawables there, and SF Symbols' names are none, so the tabs showed no
 * icon above their titles. Android's bar takes the app's own icons, Lucide's SVG, which it fits to its slot and tints
 * (the selected tab in the theme's primary), one icon for both states.
 */
const SVG_ICONS: Record<TabId, string> = {
  overview: Lucide.Gauge,
  flow: Lucide.Grid3x3,
  settings: Lucide.Settings,
};

/** A tab's icons on the system's bar: SF Symbols on iOS, Lucide's SVG documents on Android. */
export function tabIcons(id: TabId, android: boolean): { icon: JSX.Element; selectedIcon: JSX.Element } {
  if (android) {
    const icon = <TabIcon svg={svgMarkup(SVG_ICONS[id])} />;
    return { icon, selectedIcon: icon };
  }
  return { icon: <TabIcon symbol={SYMBOLS[id].icon} />, selectedIcon: <TabIcon symbol={SYMBOLS[id].selected} /> };
}

// UIKit can present the first window while its scene is still inactive. Read the
// initial session once there, but only keep a timer while the scene is active.
const polling = computed(() => {
  if (!languageReady()) return "off";
  const state = lifecycle();
  if (state === "active") return "active";
  return state === "inactive" && !ready() ? "initial" : "off";
});

/**
 * Reads native now and then every two seconds while the app is active; stops in the background, with no timer left.
 * Coming to the front asks again at once: a request still out from before is old, and its answer is not used.
 */
function usePolling(): void {
  useTraffic(() => polling() === "active" && tab() === "overview");
  effect(() => {
    const mode = polling();
    if (mode === "off") return;
    return untracked(() => {
      if (mode === "initial") {
        void refresh().finally(openLinkPage);
        return;
      }
      void refresh({ fresh: true }).finally(openLinkPage);
      const timer = setInterval(() => void refresh().finally(openLinkPage), POLL_MS);
      return () => clearInterval(timer);
    });
  });
}

/** Which page shows: nothing until native's first answer and the language are in, then the login page or the tabs. */
const account = computed(() => snapshot().account);
const configured = computed(() => snapshot().configured);
const view = computed<"loading" | "login" | "tabs">(() => {
  if (!ready() || !languageReady()) return "loading";
  return configured() && account() ? "tabs" : "login";
});

/**
 * Setup links from the system: checked, then shown in the fields of the page that confirms them. A link that comes
 * before the first status (a cold start) is only noted; once it is known who is signed in, an account is taken to the
 * change-service page, which takes the offer, and no account leaves it to the login page. Noted once, so a later
 * poll or a return from the background navigates nowhere.
 *
 * Nothing here is written from an effect: the link is noted in the listener that got it, and the page opens in
 * the listener (a link that comes when it is known who is signed in) or when the first status has been taken in
 * (a poll that ended).
 */
let linkWaiting = false;

/** Takes an account to the change-service page for the link noted, once it is known who is signed in. */
function openLinkPage(): void {
  if (!linkWaiting) return;
  const shown = untracked(view);
  if (shown === "loading") return;
  linkWaiting = false;
  if (shown !== "tabs") return;
  tab.set("settings");
  const top = untracked(stacks.settings.routes).at(-1);
  if (top?.page !== "service") stacks.settings.push({ page: "service" });
}

function useLinks(): void {
  effect(() =>
    untracked(() => {
      try {
        return UrlScheme.on("open", ({ url }) => {
          if (!/^dingo:/i.test(url)) return;
          putOffer(readLink(url));
          linkWaiting = true;
          openLinkPage();
        });
      } catch {
        return undefined;
      }
    }),
  );
}

export function MobileApp() {
  usePolling();
  useLinks();

  // Signing out lands on the login page; the next sign-in starts at the overview.
  // `account` and `configured` are memos: a snapshot that changes only its byte counts wakes neither.
  let had = false;
  effect(() => {
    const signedIn = !!account();
    if (had && !signedIn) untracked(resetNavigation);
    had = signedIn;
  });

  return (
    <View class="flex-1" style={{ backgroundColor: palette().page }}>
      <If when={view() === "loading"}>
        <Splash />
      </If>
      <If when={view() === "login"}>
        <Login />
      </If>
      <If when={view() === "tabs"}>
        <Tabs />
      </If>
      <NoticeHost />
    </View>
  );
}

function Splash() {
  return (
    <View testID="loading" class="flex-1 items-center justify-center" accessibilityLiveRegion="polite">
      <DingoMark size={64} />
      <If when={languageReady() && !!snapshot().error}>
        <Text class="mt-4 px-6 text-center" style={{ color: palette().muted }}>{snapshot().error}</Text>
      </If>
    </View>
  );
}

/** Shows tab `next`; choosing the tab shown again goes back to its first page, as the system's tab bars do. */
function choose(next: TabId): void {
  if (next === untracked(tab)) stacks[next].popToRoot();
  tab.set(next);
}

/** A hardware keyboard (iPad): Command-1, -2 and -3 choose the tabs, as the system's tab bars do. */
function useTabKeys(): void {
  try {
    keymap.bind(
      { "mod+1": () => choose("overview"), "mod+2": () => choose("flow"), "mod+3": () => choose("settings") },
      { when: "notEditing" },
    );
  } catch {
    // No hardware keyboard bindings here.
  }
}

/**
 * The Android back button. Dialogs take it first (the scanner, a question), and a page pushed over a tab is popped by
 * the tab's stack, which NSH does when no listener takes the press (listeners run before stacks, so one that only
 * handles the tab's own first page lets that through). From the first page of another tab it goes to the overview, the
 * first tab, as Material's navigation bars do; from the overview's first page the app leaves, as the system does.
 */
function useBackButton(): void {
  if (!isAndroid()) return;
  try {
    BackHandler.on("press", () => {
      const current = untracked(tab);
      if (untracked(() => stacks[current].routes().length) > 1) return false;
      if (current === "overview") return false;
      tab.set("overview");
      return true;
    });
  } catch {
    // No back button listeners here.
  }
}

/**
 * The system's tab bar, floating over the bottom of the pages as Liquid Glass does: the pages run the whole height
 * of the window beneath it (their content shows through the glass) and each ends its content above it by `tabBarInset`,
 * the bar's height as laid out. The bar sits on its own layer, out of the pages' flow, so a window that is being
 * resized moves nothing but the bar: the pages keep their place, and the tabs are not mounted again. Its items
 * are made once per language, not once per frame.
 */
function FloatingTabBar() {
  const index = computed(() => TABS.indexOf(tab()));
  const items = computed(() =>
    TABS.map((id) => ({ title: TITLES[id](), ...tabIcons(id, isAndroid()) })),
  );
  cleanup(() => tabBarInset.set(0));
  return (
    <View
      testID="tab-bar-layer"
      class="absolute left-0 right-0 bottom-0"
      style={{ zIndex: 10 }}
      onLayout={(e) => {
        // Rounded to the point and written only when it moved: a resize that keeps the bar's height changes nothing.
        const h = Math.round(e.bounds.size.height);
        if (h !== untracked(tabBarInset)) tabBarInset.set(h);
      }}
    >
      <TabBar
        testID="tab-bar"
        class="min-h-[49px]"
        // Android's bar takes the element's background: the page's own card color, as the settings' groups do.
        style={isAndroid() ? { backgroundColor: palette().card } : undefined}
        items={items()}
        selectedIndex={index()}
        onChange={(e) => {
          const next = TABS[e.index];
          if (next) choose(next);
        }}
      />
    </View>
  );
}

function Tabs() {
  useTabKeys();
  useBackButton();
  return (
    <View class="flex-1">
      {/* Under a floating bar the pages run the window's whole height; beside an in-flow one, down to it. */}
      <View class={tabBarAvailable ? "absolute inset-0" : "flex-1 relative"}>
        <TabPane id="overview">
          <NavStack testID="stack-overview" state={stacks.overview} class="flex-1">
            {() => (
              <NavPage title={t("mobile.tab.overview")} headerLargeTitle testID="page-overview">
                <Overview />
              </NavPage>
            )}
          </NavStack>
        </TabPane>
        <TabPane id="flow">
          <NavStack testID="stack-flow" state={stacks.flow} class="flex-1">
            {(route) => {
              if (route.page === "day") {
                return (
                  <NavPage title={t("mobile.tab.flow")} testID="page-day">
                    <DayPage year={route.year} month={route.month} day={route.day} />
                  </NavPage>
                );
              }
              if (route.page === "connections") {
                return (
                  <NavPage title={t("mobile.flow.connections")} testID="page-connections">
                    <ConnectionsPage />
                  </NavPage>
                );
              }
              return (
                <NavPage title={t("mobile.tab.flow")} headerLargeTitle testID="page-flow">
                  <FlowHome />
                </NavPage>
              );
            }}
          </NavStack>
        </TabPane>
        <TabPane id="settings">
          <NavStack testID="stack-settings" state={stacks.settings} class="flex-1">
            {(route) => {
              if (route.page === "service") {
                return (
                  <NavPage title={t("mobile.service.title")} testID="page-service">
                    <ServicePage />
                  </NavPage>
                );
              }
              if (route.page === "language") {
                return (
                  <NavPage title={t("mobile.settings.language")} testID="page-language">
                    <LanguagePage />
                  </NavPage>
                );
              }
              if (route.page === "engine-resources") {
                return (
                  <NavPage title={t("engineResources.title")} testID="page-engine-resources">
                    <EngineResourcePage />
                  </NavPage>
                );
              }
              return (
                <NavPage title={t("mobile.tab.settings")} headerLargeTitle testID="page-settings">
                  <SettingsHome />
                </NavPage>
              );
            }}
          </NavStack>
        </TabPane>
      </View>
      {tabBarAvailable ? <FloatingTabBar /> : <FallbackTabs />}
    </View>
  );
}

/**
 * A tab's stack: kept mounted with its pages while another tab shows, and kept laid out at its full size too,
 * only hidden. Taking a hidden tab out of layout (`display: none`) shrank its scroll views to nothing and back
 * on every switch, and UIKit then placed their content anew, at times scrolled to the bottom. Hidden, it keeps
 * its frames and its place, takes no touches, and is left out by screen readers.
 */
function TabPane(props: { id: TabId; children: JSX.Element }) {
  const shown = () => tab() === props.id;
  return (
    <View
      testID={`pane-${props.id}`}
      class="absolute inset-0"
      style={{ visibility: shown() ? "visible" : "hidden", zIndex: shown() ? 1 : 0, pointerEvents: shown() ? "auto" : "none" }}
      accessibilityElementsHidden={!shown()}
      importantForAccessibility={shown() ? "auto" : "no-hide-descendants"}
    >
      <PaneContext.Provider value={props.id}>{props.children}</PaneContext.Provider>
    </View>
  );
}

/** Where the platform has no system tab bar: the same three tabs, drawn by the app. */
function FallbackTabs() {
  const options = computed(() => TABS.map((id) => ({ id, label: TITLES[id]() })));
  return (
    <View style={{ backgroundColor: palette().card, borderTopWidth: HAIRLINE, borderColor: palette().line, padding: SPACE.control }}>
      <Segmented testID="tab" label="Dingo" options={options()} value={tab()} onChange={choose} />
    </View>
  );
}

/** Mounts the mobile client as the app's one surface. */
export function startMobile(): () => void {
  applyMobileTheme();
  void initLanguage();
  return mount(MobileApp);
}
