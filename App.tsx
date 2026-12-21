import { cleanup, computed, effect, mount, platform, signal, Text, untracked, View } from "nsh";
import { Application, currentWindow, Menu, Window, type WindowRef } from "nsh/desktop";
import { t } from "nsh/i18n";
import { ready, refresh, snapshot, useTraffic } from "./src/client";
import { Flow } from "./src/flow/Flow";
import { initLanguage, languageReady } from "./src/language";
import { quitMenuItem, setupWindowsLifecycle } from "./src/lifecycle";
import { IS_WINDOWS } from "./src/platform";
import { Settings } from "./src/Settings";
import { setupTray, TrayPanel } from "./src/tray";
import { ConnectSwitch, elapsedText, StatusLight, tunnel, useClock } from "./src/ui/connection";
import { Login } from "./src/ui/Login";
import { reduced } from "./src/ui/motion";
import { Overview } from "./src/ui/Overview";
import { closeSetup, listenForLinks, setupOpen } from "./src/setup";
import { Setup } from "./src/ui/Setup";
import { Loading } from "./src/ui/Status";
import { UpdateNotice } from "./src/ui/UpdateNotice";
import { applyTheme } from "./src/ui/theme";
import { colors, FONT_SIZE, glass, paper, SPACE, status } from "./src/ui/tokens";
import { Toolbar, TOOLBAR_HEIGHT, type Page } from "./src/ui/Toolbar";
import { startAutoUpdate } from "./src/update";
import { startMobile } from "./src/mobile/App";

/** iPhone, iPad (Mac Catalyst included) and Android: the mobile client, with none of the desktop's windows, tray or updates. */
const MOBILE = platform.os === "ios" || platform.os === "android";

const page = signal<Page>("overview");
/** The page Settings goes back to. */
let home: Page = "overview";

/** The flow page's sheet follows the system's appearance as the glass does: the page's own color, which the paper family's inks are written for. */
const flowSurface = () => colors().page;
/**
 * The window's own surface: glass that follows the system's appearance (dark glass in the dark, frosted white in the
 * light, reactive). On Windows, where Windows 10 has no material behind it and Windows 11's is lighter, a solid card.
 */
const windowSurface = () => (IS_WINDOWS ? colors().card : glass().surface);

/** Overview, settings and login: a compact panel. The flow page: a wide one that fits its graph. */
const COMPACT = { size: { width: 380, height: 490 }, min: { width: 360, height: 460 }, max: { width: 520, height: 780 } };
const WIDE = { size: { width: 800, height: 580 }, min: { width: 600, height: 420 } };

function showWindow() {
  const win = Window.get("main");
  win?.show();
  win?.focus();
}

function go(next: Page) {
  if (next !== "settings") home = next;
  page.set(next);
}

function openSettings() {
  go("settings");
  showWindow();
}

function openPage(next: Page) {
  go(next);
  showWindow();
}

/** Resizes the window for the page it shows, remembering each size the user gave it. */
function fitter(win: WindowRef) {
  const sizes = { compact: COMPACT.size, wide: WIDE.size };
  let current: "compact" | "wide" | null = null;
  return (wide: boolean) => {
    const next = wide ? "wide" : "compact";
    if (next === current) return;
    const state = win.state();
    if (current !== null && state) sizes[current] = { width: state.bounds.size.width, height: state.bounds.size.height };
    const first = current === null;
    current = next;
    if (wide) win.set({ minSize: WIDE.min, maxSize: null, maximizable: true });
    else win.set({ minSize: COMPACT.min, maxSize: COMPACT.max, maximizable: false });
    if (first) return;
    const size = sizes[next];
    // Grow from where the window is, but keep it on its display.
    let origin: { x: number; y: number } | undefined;
    const area = state?.display?.visibleBounds;
    if (state && area) {
      const right = area.origin.x + area.size.width;
      const bottom = area.origin.y + area.size.height;
      origin = {
        x: Math.max(area.origin.x, Math.min(state.bounds.origin.x, right - size.width)),
        y: Math.max(area.origin.y, Math.min(state.bounds.origin.y, bottom - size.height)),
      };
    }
    // The window grows in place, not gliding, when the user asks for less motion.
    win.setBounds({ origin, size, animated: !reduced() });
  };
}

function Root() {
  useTraffic(languageReady);
  // The native side is the truth: read it now, then every two seconds. The first read waits for the saved
  // language, so that native hears the language the window shows from its very first request.
  effect(() => {
    if (!languageReady()) return;
    return untracked(() => {
      void refresh();
      const timer = setInterval(() => void refresh(), 2000);
      return () => clearInterval(timer);
    });
  });

  // The menu bar item (Windows: the notification area icon) lives as long as the app does.
  effect(() => untracked(() => setupTray(showWindow, openSettings)));

  // Windows: the app lives in the tray; only an explicit quit ends it, disconnecting first.
  if (IS_WINDOWS) effect(() => untracked(() => setupWindowsLifecycle()));

  // Setup links, at launch or while the app runs: they open the setup page to be confirmed, never applied as they come.
  effect(() => untracked(() => listenForLinks(showWindow)));

  // Updates are found and downloaded in the background, signed in or not; only the restart waits for the user.
  // It starts once the saved language is known, so that release notes come in the language the window shows.
  effect(() => {
    if (!languageReady()) return;
    return untracked(() => startAutoUpdate());
  });

  // Dock icon clicked while the window is hidden (Windows: Dingo launched again while it runs).
  cleanup(Application.on("reopen", showWindow));

  // Signing out lands on the login page; the next sign-in starts at the overview.
  let hadAccount = false;
  effect(() => {
    const account = snapshot().account;
    if (hadAccount && !account) untracked(() => go("overview"));
    hadAccount = !!account;
  });

  // The application menu is written in the language of the moment: it is built again when the language changes.
  effect(() => applicationMenu());

  const loaded = () => ready() && languageReady();
  const signedIn = computed(() => loaded() && snapshot().configured && !!snapshot().account);
  const view = computed<"loading" | "setup" | "login" | Page>(() => {
    if (!loaded()) return "loading";
    if (setupOpen()) return "setup";
    if (page() === "settings") return "settings";
    if (!snapshot().configured) return "setup";
    if (!snapshot().account) return "login";
    return page();
  });
  // The flow page is the wide one. Read from its own inputs, not from `view`: the toolbar's classes read it while the
  // window is still loading, and a `view` that moves on from there would be recomputed inside those reads.
  const wide = computed(() => page() === "flow" && !setupOpen() && signedIn());

  const fit = fitter(currentWindow());
  effect(() => {
    const w = wide();
    untracked(() => fit(w));
  });

  const back = () => go(signedIn() ? home : "overview");
  /** The setup page goes back where it was opened from; with no service set up it is the only page. */
  const setupBack = computed(() => view() === "setup" && snapshot().configured);
  /** The overview / flow switcher and the settings button belong to those two pages alone, not to settings, setup or login. */
  const mainPage = computed<Page | undefined>(() => {
    const v = view();
    return signedIn() && (v === "overview" || v === "flow") ? v : undefined;
  });

  return (
    <View testID="window" class="flex-1" style={{ backgroundColor: wide() ? flowSurface() : windowSurface() }}>
      <Toolbar
        surface={wide() ? "paper" : "glass"}
        page={mainPage()}
        onPage={mainPage() ? go : undefined}
        onSettings={mainPage() ? openSettings : undefined}
        onBack={view() === "settings" ? back : setupBack() ? closeSetup : undefined}
        title={view() === "settings" ? t("settings.title") : setupBack() ? t("setup.title") : undefined}
        trailing={wide() ? <FlowStatus /> : undefined}
        maximizable={wide()}
      />
      <UpdateNotice surface={wide() ? "paper" : "glass"} />
      <View class="flex-1">
        <If when={view() === "overview"}>
          <Overview />
        </If>
        <If when={view() === "flow"}>
          <Flow />
        </If>
        <If when={view() === "settings"}>
          <Settings />
        </If>
        <If when={view() === "login"}>
          <Login />
        </If>
        <If when={view() === "setup"}>
          <Setup />
        </If>
        <If when={view() === "loading"}>
          <Loading />
        </If>
      </View>
    </View>
  );
}

/** The flow page's toolbar carries the connection: its light, its state and time, and a small switch. */
function FlowStatus() {
  const now = useClock();
  return (
    <View class="flex-row items-center" style={{ gap: SPACE.compact }} accessibilityLiveRegion="polite">
      <StatusLight size={6} />
      {/* The toolbar's inks are the paper family's: they follow the system's appearance with the page under them. */}
      <Text testID="status-title" class="font-semibold" style={{ color: tunnel.failed() ? status().danger : paper().ink, fontSize: FONT_SIZE.caption }}>
        {tunnel.label()}
      </Text>
      <Text class="font-mono min-w-[44px]" style={{ color: paper().muted, fontSize: FONT_SIZE.footnote, fontVariant: ["tabular-nums"] }}>
        {elapsedText(now)}
      </Text>
      <ConnectSwitch surface="paper" />
    </View>
  );
}

/** Sets the application menu. Reads `t`, so calling it in an effect rewrites the menu with the language. */
function applicationMenu() {
  Menu.setApplicationMenu([
    {
      label: "Dingo",
      submenu: [
        { role: "about" },
        { type: "separator" },
        { label: t("menu.settings"), shortcut: "mod+,", onSelect: openSettings },
        { type: "separator" },
        { role: "hide" },
        { role: "hideOthers" },
        { role: "showAll" },
        { type: "separator" },
        quitMenuItem(),
      ],
    },
    {
      label: t("menu.edit"),
      submenu: [
        { role: "undo" },
        { role: "redo" },
        { type: "separator" },
        { role: "cut" },
        { role: "copy" },
        { role: "paste" },
        { role: "selectAll" },
      ],
    },
    {
      label: t("menu.view"),
      submenu: [
        { label: t("menu.overview"), shortcut: "mod+1", onSelect: () => openPage("overview") },
        { label: t("menu.flow"), shortcut: "mod+2", onSelect: () => openPage("flow") },
      ],
    },
    {
      label: t("menu.window"),
      submenu: [{ role: "minimize" }, { role: "close" }, { type: "separator" }, { label: t("menu.showApp"), onSelect: showWindow }],
    },
  ]);
}

if (MOBILE) startMobile();
else mountDesktop();

function mountDesktop() {
  applyTheme();
  void initLanguage();
  mount(() => (
    <>
      <Window
        id="main"
        title="Dingo"
        titleBar={IS_WINDOWS ? { style: "hidden", height: TOOLBAR_HEIGHT, controls: "app" } : { style: "hidden", height: TOOLBAR_HEIGHT }}
        backdrop="popover"
        defaultSize={COMPACT.size}
        minSize={COMPACT.min}
        maxSize={COMPACT.max}
        maximizable={false}
        restoreBounds
        closeOnPress={false}
        // Closing hides the window (Windows: to the notification area); Dingo keeps running until it is quit.
        onClosePress={() => Window.get("main")?.hide()}
      >
        {Root}
      </Window>
      <TrayPanel />
    </>
  ));
}
