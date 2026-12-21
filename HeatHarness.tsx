// Test entry for the panel's heat map on its own, in the main window: hardware keys reach the main window's focus in
// `nsh test`, but not the panel's popup window, and not a view's `onKeyDown`. So the harness holds the grid's own key
// handler (`gridKeys`) and sends it a key when a menu shortcut is pressed (a shortcut leaves the keyboard focus where it
// was, as the keys of a grid do). A field before the grid starts the Tab chain, a button after it shows where the next
// Tab goes.
import { Text, View, effect, mount, signal, untracked } from "nsh";
import { Button, Input } from "nsh/base";
import { Menu, Window } from "nsh/desktop";
import { gridKeys, Heat } from "./src/tray";

const after = signal(0);

/** The keys the test sends, by the shortcut that sends each (`mod+1`, `mod+2`, ...), alone and with a shortcut modifier held. */
const SENT = [
  { shortcut: "mod+1", key: "ArrowLeft", held: null },
  { shortcut: "mod+2", key: "ArrowRight", held: null },
  { shortcut: "mod+3", key: "ArrowUp", held: null },
  { shortcut: "mod+4", key: "ArrowDown", held: null },
  { shortcut: "mod+5", key: "Home", held: null },
  { shortcut: "mod+6", key: "End", held: null },
  { shortcut: "mod+7", key: "PageDown", held: null },
  { shortcut: "mod+8", key: "End", held: "control" },
  { shortcut: "mod+9", key: "ArrowRight", held: "alt" },
  { shortcut: "mod+0", key: "ArrowRight", held: "platform" },
] as const;

function Root() {
  effect(() =>
    untracked(() => {
      Menu.setApplicationMenu([
        {
          label: "Keys",
          submenu: SENT.map(({ shortcut, key, held }) => ({
            label: `${key}${held ? ` ${held}` : ""}`,
            shortcut,
            onSelect: () => gridKeys.current?.({ key, modifiers: { control: held === "control", alt: held === "alt", platform: held === "platform" } }),
          })),
        },
      ]);
    }),
  );
  return (
    <View class="flex-1 bg-background" style={{ width: 324 }}>
      <Input testID="before" accessibilityLabel="before" />
      <Heat />
      <Button testID="after" accessibilityLabel="after" onPress={() => after.update((n) => n + 1)}>
        <Text>{`after ${after()}`}</Text>
      </Button>
    </View>
  );
}

mount(() => (
  <Window id="main" title="Dingo" defaultSize={{ width: 340, height: 520 }}>
    {Root}
  </Window>
));
