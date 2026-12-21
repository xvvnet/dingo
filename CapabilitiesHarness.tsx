// Test entry for NSH capability boundaries: runs the declared least-privilege
// calls and the denied boundaries on mount, and exposes window-open buttons so
// tests can check the three-window grant and its refusal of a fourth window.

import { Button } from "nsh/base";
import { Clipboard, effect, host, mount, openUrl, signal, Text, untracked, View } from "nsh";
import { Application, Menu, Tray, Window, type WindowRef } from "nsh/desktop";
import trayIcon from "./src/assets/tray-idle.svg";

const lines = signal<string[]>([]);
const popups: WindowRef[] = [];

function record(key: string, value: string) {
  lines.update((list) => [...list, `${key}=${value}`]);
}

function failure(error: unknown): string {
  const e = error as { code?: string; permission?: string; resource?: string; name?: string };
  return JSON.stringify({
    code: e?.code ?? null,
    permission: e?.permission ?? null,
    resource: e?.resource ?? null,
    name: e?.name ?? null,
  });
}

async function probe() {
  try {
    const r = await fetch("https://example.invalid/capabilities");
    record("fetch", `ok:${r.status}`);
  } catch (error) {
    record("fetch", failure(error));
  }

  try {
    const r = await openUrl("https://example.invalid/page");
    record("open-https", JSON.stringify({ opened: r.opened }));
  } catch (error) {
    record("open-https", failure(error));
  }
  for (const url of [
    "http://example.invalid/page",
    "mailto:help@example.invalid",
    "javascript:alert(1)",
    "file:///tmp/dingo-capabilities",
  ]) {
    try {
      const r = await openUrl(url);
      record(`open:${url}`, JSON.stringify({ opened: r.opened }));
    } catch (error) {
      record(`open:${url}`, failure(error));
    }
  }

  for (const [name, call] of [
    ["readText", () => Clipboard.readText()],
    ["writeText", () => Clipboard.writeText("changed")],
    ["hasText", () => Clipboard.hasText()],
  ] as const) {
    try {
      const value = await call();
      record(`clipboard:${name}`, JSON.stringify(value));
    } catch (error) {
      record(`clipboard:${name}`, failure(error));
    }
  }

  try {
    const value = await host.call("qrScanner", {});
    record("host-call", JSON.stringify(value));
  } catch (error) {
    record("host-call", failure(error));
  }
  record("host-params", JSON.stringify(host.params));

  try {
    Menu.setApplicationMenu([
      { label: "Probe", submenu: [{ label: "Mark", shortcut: "mod+9", onSelect: () => record("menu", "selected") }] },
    ]);
    record("menu-set", "ok");
  } catch (error) {
    record("menu-set", failure(error));
  }
  try {
    Tray.set({ icon: trayIcon, tooltip: "Dingo capabilities probe", menu: [] });
    record("tray-set", "ok");
  } catch (error) {
    record("tray-set", failure(error));
  }

  for (const [key, options] of [
    ["window-kind", { id: "bad-kind", kind: "dialog" as const, focusable: false }],
    ["window-level", { id: "bad-level", kind: "popup" as const, level: "aboveDock" as const, focusable: false }],
  ] as const) {
    try {
      Window.open(() => <Text>{options.id}</Text>, options);
      record(key, "opened");
    } catch (error) {
      record(key, failure(error));
    }
  }
  record("ready", "1");
}

function openPopup(id: string, level: "floating" | "desktopIcon") {
  try {
    popups.push(Window.open(() => <Text>{id}</Text>, { id, kind: "popup", level, focusable: false }));
    record(`window-${id}`, "opened");
  } catch (error) {
    record(`window-${id}`, failure(error));
  }
}

function App() {
  effect(() => untracked(() => void probe()));
  return (
    <View class="flex-1 gap-2 p-4">
      <Button testID="open-popup-1" onPress={() => openPopup("popup-1", "floating")}>
        <Text>open one</Text>
      </Button>
      <Button testID="open-popup-2" onPress={() => openPopup("popup-2", "desktopIcon")}>
        <Text>open two</Text>
      </Button>
      <Button testID="open-popup-3" onPress={() => openPopup("popup-3", "floating")}>
        <Text>open three</Text>
      </Button>
      <Button testID="quit-app" onPress={() => Application.quit()}>
        <Text>quit</Text>
      </Button>
      <Text testID="cap-log">{lines().join("\n")}</Text>
    </View>
  );
}

mount(() => (
  <Window id="main" title="Capabilities" defaultSize={{ width: 420, height: 320 }}>
    {App}
  </Window>
));
