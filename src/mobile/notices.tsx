// Errors as the system shows a passing notice: a card that drops in under the status bar, over the page
// rather than in it, so nothing on the page moves when one comes or goes. Pages keep saying `<Banner>` where
// the error belongs; the banner only puts its message here, and `NoticeHost` (once, at the app's root) shows it.
//
// None of it is modal: a notice never blocks a press on the page or waits in line behind another dialog (the
// trust prompt is one), and the same message from several pages shows once. A notice stays until it is
// dismissed or its page has nothing more to say: none is timed out unread. Several different ones stack.

import { announce, cleanup, computed, context, createMotion, effect, safeAreaInsets, signal, Text, untracked, View } from "nsh";
import { Button } from "nsh/base";
import { Haptics } from "nsh/mobile";
import { t } from "nsh/i18n";
import { tab, type TabId } from "./state";
import { palette, RADIUS, SPACE } from "./theme";

/** The tab whose pane a page is in (`null`: not in a tab, the login page), so a hidden tab's notice waits. */
export const PaneContext = context<TabId | null>(null);

/** Whether the page reading it is the one shown: outside the tabs, or in the tab chosen (reactive). */
export function usePaneShown(): () => boolean {
  const pane = PaneContext();
  return () => pane === null || tab() === pane;
}

type Notice = {
  key: number;
  testID: string;
  pane: TabId | null;
  message: string;
  dismissLabel?: string;
  onDismiss?: () => void;
  /** The message the user closed: this notice stays hidden until it says something else. */
  dismissed: string | null;
};

const notices = signal<readonly Notice[]>([]);
let nextKey = 0;

function update(key: number, change: (n: Notice) => Notice | null): void {
  const list = untracked(notices);
  const next: Notice[] = [];
  for (const n of list) {
    if (n.key !== key) next.push(n);
    else {
      const changed = change(n);
      if (changed) next.push(changed);
    }
  }
  notices.set(next);
}

/** The notices to show now: those of the pane shown, not dismissed, each message once (the first said). */
export const shownNotices = computed<readonly Notice[]>(() => {
  const current = tab();
  const seen = new Set<string>();
  const out: Notice[] = [];
  for (const n of notices()) {
    if (n.pane !== null && n.pane !== current) continue;
    if (n.message === "" || n.message === n.dismissed || seen.has(n.message)) continue;
    seen.add(n.message);
    out.push(n);
  }
  return out;
});

/**
 * Puts a page's error up while the calling component lives: `props` is read again as it changes (a new
 * message shows even after the last one was closed). Called by `Banner`.
 */
export function useNotice(props: { testID: string; message: string; dismissLabel?: string; onDismiss?: () => void }): void {
  const key = ++nextKey;
  const pane = PaneContext();
  effect(() => {
    const value = { testID: props.testID, message: props.message, dismissLabel: props.dismissLabel, onDismiss: props.onDismiss };
    untracked(() => {
      if (untracked(notices).some((n) => n.key === key)) update(key, (n) => ({ ...n, ...value }));
      else notices.set([...untracked(notices), { key, pane, dismissed: null, ...value }]);
    });
  });
  cleanup(() => untracked(() => update(key, () => null)));
}

/** Closes notice `key`: hidden at once, and the page told (`onDismiss`) so it can clear the error itself. */
function dismiss(key: number): void {
  const n = untracked(notices).find((x) => x.key === key);
  if (!n) return;
  update(key, (x) => ({ ...x, dismissed: x.message }));
  n.onDismiss?.();
}

/** Clears every notice: tests, and a session that starts over. */
export function clearNotices(): void {
  notices.set([]);
}

/** The notices, over everything at the top of the surface. Mounted once, at the app's root. */
export function NoticeHost() {
  const insets = safeAreaInsets();
  // Each message is read out once when it first shows, and felt as an error; one closed and said again is new.
  let said = new Set<string>();
  effect(() => {
    const now = new Set(shownNotices().map((n) => `${n.key}\u0000${n.message}`));
    untracked(() => {
      for (const id of now) {
        if (said.has(id)) continue;
        const message = id.slice(id.indexOf("\u0000") + 1);
        try {
          announce(message);
        } catch {
          // No screen reader announcements here.
        }
        try {
          Haptics.notification("error");
        } catch {
          // No haptics here.
        }
      }
    });
    said = now;
  });
  return (
    <If when={shownNotices().length > 0}>
      <View
        testID="notices"
        class="absolute left-0 right-0 top-0 items-center"
        style={{
          pointerEvents: "box-none",
          zIndex: 10,
          gap: SPACE.compact,
          paddingTop: insets().top + SPACE.compact,
          paddingLeft: Math.max(SPACE.page, insets().left),
          paddingRight: Math.max(SPACE.page, insets().right),
        }}
      >
        <Each of={shownNotices()} key={(n) => n.key}>
          {(n) => <NoticeCard notice={n()} />}
        </Each>
      </View>
    </If>
  );
}

function NoticeCard(props: { notice: Notice }) {
  const motion = createMotion({ enter: "fadeInDown", duration: 220 });
  const label = () => props.notice.dismissLabel || t("mobile.overview.dismiss");
  return (
    <View
      testID={props.notice.testID}
      role="alert"
      accessibilityLiveRegion="assertive"
      class="w-full max-w-[520px] flex-row items-center"
      style={{
        ...motion.style,
        gap: SPACE.control,
        borderRadius: RADIUS.card,
        paddingLeft: SPACE.card,
        paddingRight: SPACE.compact,
        paddingTop: SPACE.compact,
        paddingBottom: SPACE.compact,
        backgroundColor: palette().card,
        backdropFilter: "blur(20px)",
        borderWidth: 0.5,
        borderColor: palette().line,
        boxShadow: [{ x: 0, y: 6, blur: 18, color: "#0000002e" }],
      }}
      ios={{ backdropMaterial: "thick" }}
    >
      <Text accessibilityElementsHidden class="text-[15px] font-bold" style={{ color: palette().danger }}>
        !
      </Text>
      <View selectable class="flex-1 min-w-0 py-1">
        <Text class="text-[14px] leading-5" style={{ color: palette().ink }}>
          {props.notice.message}
        </Text>
      </View>
      <Button
        testID={`${props.notice.testID}-dismiss`}
        accessibilityLabel={label()}
        onPress={() => dismiss(props.notice.key)}
        hitSlop={SPACE.compact}
        class="min-h-[44px] min-w-[44px] items-center justify-center active:opacity-60"
        style={{ paddingLeft: SPACE.compact, paddingRight: SPACE.compact }}
      >
        <Text class="text-[14px] font-medium" style={{ color: palette().accent }}>
          {label()}
        </Text>
      </Button>
    </View>
  );
}
