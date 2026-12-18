// Test entry for the menu bar panel: the main window stands in for App.tsx's composition.
import { Text, View, effect, mount, signal, untracked } from "nsh";
import { Button } from "nsh/base";
import { Window } from "nsh/desktop";
import { refresh } from "./src/client";
import { setupTray, togglePanel, TrayPanel } from "./src/tray";

const log = signal<string[]>([]);

function Root() {
  effect(() =>
    untracked(() => {
      void refresh();
      const timer = setInterval(() => void refresh(), 2000);
      return () => clearInterval(timer);
    }),
  );
  effect(() =>
    untracked(() =>
      setupTray(
        () => log.update((l) => [...l, "window"]),
        () => log.update((l) => [...l, "settings"]),
      ),
    ),
  );
  return (
    <View class="flex-1 bg-background">
      <Button testID="icon" onPress={() => togglePanel({ origin: { x: 900, y: 0 }, size: { width: 80, height: 24 } })}>
        <Text>icon</Text>
      </Button>
      <Text testID="log">{log().join(",")}</Text>
    </View>
  );
}

mount(() => (
  <>
    <Window id="main" title="Dingo" defaultSize={{ width: 410, height: 540 }}>
      {Root}
    </Window>
    <TrayPanel />
  </>
));
