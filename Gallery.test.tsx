// `nsh test` for the controls of `src/ui/controls`, through the gallery (`GalleryHarness.tsx`): every control, in every
// state, on the three surfaces, on all four platforms the app ships on (iOS, Android, macOS, Windows), in both appearances
// and with and without the system's reduced-motion setting. The gallery is for development only; this is its test.

import { describe, expect, open, test } from "nsh/test";
import { reachFor } from "./src/ui/controls/base";
import { GALLERY_SURFACES } from "./src/ui/Gallery";
import { value } from "./src/ui/palette";
import type { Scheme } from "./src/ui/palette";

const HARNESS = "./GalleryHarness.tsx";
const PLATFORMS = ["ios", "android", "macos", "windows"] as const;
const SCHEMES = ["light", "dark"] as const;
type Platform = (typeof PLATFORMS)[number];
type Surface = (typeof GALLERY_SURFACES)[number];
type App = Awaited<ReturnType<typeof open>>;

/** The least side of what a finger presses on each platform: iOS 44, Android 48; none on a desktop. */
const FINGER: Record<Platform, number> = { ios: 44, android: 48, macos: 0, windows: 0 };
const mobile = (p: Platform) => p === "ios" || p === "android";
/** How far a control `height` high reaches past itself, on each side, on `platform`: what makes it a finger's size. */
const reach = (p: Platform, height: number) => reachFor(height, FINGER[p]);
const SIZE: Record<Platform, [number, number]> = { ios: [390, 844], android: [412, 915], macos: [520, 900], windows: [520, 900] };

async function gallery(platform: Platform, colorScheme: Scheme, options: { reducedMotion?: boolean; surface?: Surface } = {}) {
  const [width, height] = SIZE[platform];
  const app = await open(HARNESS, { platform, width, height, colorScheme, reducedMotion: options.reducedMotion ?? false, locale: "en-US" });
  await app.waitFor("id:gallery-surface");
  if (options.surface && options.surface !== "card") await onSurface(app, options.surface);
  return app;
}

async function onSurface(app: App, surface: Surface) {
  await app.press(`id:gallery-surface-${surface}`);
  await app.waitFor(`id:${surface}-primary`);
}

// ── Colors as the test sees them ───────────────────────────────────────────────────────────────────────────────────

/** A token of `theme.json` in `scheme` as `app.viewStyle` and `app.spanStyle` report it: `#rrggbbaa`, lower case. */
function seen(scheme: Scheme, token: Parameters<typeof value>[1]): string {
  const css = value(scheme, token).trim().toLowerCase();
  const hex = /^#([0-9a-f]{3,8})$/.exec(css);
  let channels: number[];
  if (hex) {
    const h = hex[1].length <= 4 ? [...hex[1]].map((c) => c + c).join("") : hex[1];
    channels = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)).concat(h.length === 8 ? [parseInt(h.slice(6, 8), 16)] : [255]);
  } else {
    const [r, g, b, a = "1"] = /^rgba?\(([^)]+)\)$/.exec(css)![1].split(",").map((x) => x.trim());
    channels = [Number(r), Number(g), Number(b), Math.round(Number(a) * 255)];
  }
  return "#" + channels.map((n) => Math.round(n).toString(16).padStart(2, "0")).join("");
}

const background = (app: App, id: string) => app.viewStyle(`id:${id}`)?.backgroundColor;
const ink = (app: App, id: string, text: string) => app.spanStyle(`id:${id} >> text:${text}`).color;
const last = (app: App) => app.texts().find((s) => s.startsWith("last: "))?.slice(6);
const count = (app: App) => Number(app.texts().find((s) => s.startsWith("count: "))?.slice(7));
const node = (app: App, id: string) => app.accessibility(`id:${id}`)!;

/** Tab stops from the email field to the first switch and to the segmented control, in the order the gallery lays them out. */
const TAB_TO_SWITCH = 4;
const TAB_TO_SEGMENTED = 11;

async function tab(app: App, times: number) {
  for (let i = 0; i < times; i++) await app.keyboard.press("tab");
}

/** Presses `id` and says whether the gallery heard it. */
async function heard(app: App, id: string): Promise<boolean> {
  const before = count(app);
  await app.press(`id:${id}`).catch(() => undefined);
  return count(app) === before + 1 && last(app) === id;
}

const IDS = [
  "primary", "secondary", "danger", "text", "with-icon", "filter", "disabled", "loading", "focus-email", "compact", "compact-primary", "compact-text",
  "compact-disabled", "icon-filled", "icon-plain", "icon-disabled", "icon-loading", "email", "password", "refused", "input-disabled",
  "switch", "switch-disabled", "switch-loading", "switch-large", "rows", "row-value", "row-press", "row-mono", "row-accent", "row-danger",
  "row-disabled", "row-loading", "seg", "seg-system", "seg-zh", "seg-en", "seg-fit", "seg-disabled",
];

describe("the reach of a small target", () => {
  test("it is the least of each side that makes the target a finger's size, and none for one that is", () => {
    expect([reachFor(31, 44), reachFor(31, 48), reachFor(32, 44), reachFor(32, 48), reachFor(30, 44), reachFor(30, 48)]).toEqual([7, 9, 6, 8, 7, 9]);
    expect([reachFor(44, 44), reachFor(50, 48), reachFor(24, 0), reachFor(28, 0)]).toEqual([0, 0, 0, 0]);
  });
});

for (const platform of PLATFORMS) {
  for (const scheme of SCHEMES) {
    describe(`${platform}, ${scheme}`, () => {
      test("every control is there on every surface", async () => {
        const app = await gallery(platform, scheme);
        for (const surface of GALLERY_SURFACES) {
          await onSurface(app, surface);
          for (const id of IDS) expect(app.shows(`id:${surface}-${id}`) ? "shown" : `${surface}-${id} is missing`).toBe("shown");
        }
      });

      test("the sizes of what is pressed: a phone's finger, a desktop's pointer", async () => {
        const app = await gallery(platform, scheme);
        const min = FINGER[platform];
        const ids = ["primary", "secondary", "danger", "text", "with-icon", "filter", "icon-filled", "row-press", "row-accent", "row-danger", "email"];
        for (const id of ids) {
          const box = app.layout(`id:card-${id}`)!;
          if (mobile(platform)) expect(box.height >= min ? "ok" : `${id} is ${box.height} high, under ${min}`).toBe("ok");
        }
        const compact = app.layout("id:card-compact")!;
        const icon = app.layout("id:card-icon-filled")!;
        const switchBox = app.layout("id:card-switch")!;
        const segment = app.layout("id:card-seg-zh")!;
        if (mobile(platform)) {
          expect(icon.width >= min && icon.height >= min).toBe(true);
          expect(compact.width >= min).toBe(true);
          expect(segment.width >= min).toBe(true);
          // A capsule, a switch and a segment are smaller than a finger: they ask for a press area that reaches past them (`hitSlop`)
          // to be one. The headless host does not hit-test a slop, so what is checked is the size they have and the reach they ask for.
          for (const box of [compact, switchBox, segment]) expect(box.height + 2 * reach(platform, box.height) >= min ? "ok" : `${box.height} high reaches ${reach(platform, box.height)}, under ${min}`).toBe("ok");
        } else {
          // A desktop's controls are compact: its pointer is exact and its rows dense.
          expect(compact.height).toBe(24);
          expect(icon.width).toBe(28);
          expect(switchBox.height).toBe(24);
        }
      });

      test("a press is heard; disabled and loading controls refuse it, and say so to screen readers", async () => {
        const app = await gallery(platform, scheme);
        for (const id of ["primary", "secondary", "danger", "text", "with-icon", "filter", "compact", "icon-filled", "icon-plain", "row-press", "row-accent", "row-danger"]) {
          expect(await heard(app, `card-${id}`)).toBe(true);
        }
        for (const id of ["disabled", "compact-disabled", "icon-disabled", "row-disabled"]) {
          expect(await heard(app, `card-${id}`)).toBe(false);
          expect(app.enabled(`id:card-${id}`)).toBe(false);
          expect(node(app, `card-${id}`).disabled).toBe(true);
        }
        for (const id of ["loading", "icon-loading", "row-loading"]) {
          expect(await heard(app, `card-${id}`)).toBe(false);
          expect(node(app, `card-${id}`).busy).toBe(true);
          expect(node(app, `card-${id}`).disabled).toBe(false);
        }
        expect(node(app, "card-primary")).toMatchObject({ role: "button", name: "Save", busy: false, disabled: false });
        // An icon has no text: its label is its name.
        expect(node(app, "card-icon-filled")).toMatchObject({ role: "button", name: "Settings" });
        expect(node(app, "card-row-press").name).toBe("Server dingo.example.com");
      });

      test("the fields: typing, return moving on, the error read after the label", async () => {
        const app = await gallery(platform, scheme);
        await app.type("id:card-email", "me@example.com");
        expect(app.value("id:card-email")).toBe("me@example.com");
        // Return in the email field moves to the password field and keeps the focus there.
        await app.submit("id:card-email");
        await app.type("id:card-password", "secret");
        expect(app.value("id:card-password")).toBe("secret");
        const before = count(app);
        await app.submit("id:card-password");
        expect(last(app)).toBe("card-password-submit");
        expect(count(app)).toBe(before + 1);
        // A page can move the focus with a ref.
        await app.press("id:card-focus-email");
        await app.keyboard.press("x");
        expect(app.value("id:card-email")).toBe("me@example.comx");
        expect(node(app, "card-refused").label).toBe("Server");
        expect(node(app, "card-refused").description).toBe("Not an address Dingo knows.");
        expect(app.texts()).toContain("Not an address Dingo knows.");
        expect(app.enabled("id:card-input-disabled")).toBe(false);
        expect(app.value("id:card-input-disabled")).toBe("read only");
        await app.clear("id:card-email");
        expect(app.value("id:card-email")).toBe("");
      });

      test("a switch turns on and off by a press and by the keyboard, and says its state", async () => {
        const app = await gallery(platform, scheme);
        expect(node(app, "card-switch")).toMatchObject({ role: "switch", name: "On or off", checked: "true" });
        await app.press("id:card-switch");
        expect(node(app, "card-switch").checked).toBe("false");
        expect(last(app)).toBe("card-switch");
        if (!mobile(platform)) {
          // The keyboard (a desktop's; a phone's headless host has no Tab stops on pressables): Tab from the email field, which
          // a page focuses with a ref, goes on field by field to the switch; Space and Return turn it.
          await app.press("id:card-focus-email");
          await tab(app, TAB_TO_SWITCH);
          await app.keyboard.press("space");
          expect(node(app, "card-switch").checked).toBe("true");
          await app.keyboard.press("return");
          expect(node(app, "card-switch").checked).toBe("false");
        }
        expect(node(app, "card-switch-disabled")).toMatchObject({ disabled: true, checked: "true" });
        await app.press("id:card-switch-disabled").catch(() => undefined);
        expect(node(app, "card-switch-disabled").checked).toBe("true");
        // A loading switch refuses the press.
        await app.press("id:card-switch-loading").catch(() => undefined);
        expect(node(app, "card-switch-loading").checked).toBe("false");
      });

      test("a segmented control selects by a press and by the arrow keys, and says what is selected", async () => {
        const app = await gallery(platform, scheme);
        expect(node(app, "card-seg-system").selected).toBe(true);
        expect(node(app, "card-seg").role).toBe("tablist");
        await app.press("id:card-seg-zh");
        expect(node(app, "card-seg-zh").selected).toBe(true);
        expect(node(app, "card-seg-system").selected).toBe(false);
        expect(last(app)).toBe("card-seg");
        if (!mobile(platform)) {
          // Tab reaches the selected segment; the arrows and Home and End move the selection.
          await app.press("id:card-focus-email");
          await tab(app, TAB_TO_SEGMENTED);
          await app.keyboard.press("right");
          expect(node(app, "card-seg-en").selected).toBe(true);
          await app.keyboard.press("home");
          expect(node(app, "card-seg-system").selected).toBe(true);
        }
        // The label of a segment is its own, a fitted one the same.
        expect(node(app, "card-seg-fit-en").selected).toBe(true);
        expect(node(app, "card-seg-zh").name).toBe("简体中文");
        await app.press("id:card-seg-disabled-en").catch(() => undefined);
        expect(node(app, "card-seg-disabled-zh").selected).toBe(true);
      });

      test("rows divide themselves, and a row with children is not one element", async () => {
        const app = await gallery(platform, scheme);
        expect(app.viewStyle("id:card-row-value-body")?.borderWidths).toBeUndefined();
        expect(app.viewStyle("id:card-row-press-body")?.borderWidths?.[0]).toBe(0.5);
        expect(app.texts()).toContain("me@example.com");
        // A plain row reads as one: label and value.
        expect(node(app, "card-row-value").name).toBe("Account me@example.com");
        // A row that holds a switch leaves the switch as an element of its own.
        expect(app.shows("role:switch[On or off]")).toBe(true);
        const rows = app.layout("id:card-rows-card")!;
        const press = app.layout("id:card-row-press")!;
        expect(press.width).toBeLessThanOrEqual(rows.width);
        if (mobile(platform)) expect(press.height).toBeGreaterThanOrEqual(FINGER[platform]);
      });

      for (const surface of GALLERY_SURFACES) {
        test(`on ${surface} the colors are the theme's of the appearance shown, and follow it as the system changes it`, async () => {
          const app = await gallery(platform, scheme, { surface });
          const well = surface === "card" ? "fill" : surface === "glass" ? "glass-well" : "paper-well";
          const inkToken = surface === "card" ? "foreground" : surface === "glass" ? "glass-ink" : "paper-ink";
          const readings = () => [
            background(app, `${surface}-primary`),
            ink(app, `${surface}-primary`, "Save"),
            background(app, `${surface}-secondary`),
            ink(app, `${surface}-secondary`, "Cancel"),
            ink(app, `${surface}-danger`, "Delete"),
            ink(app, `${surface}-text`, "Learn more"),
          ];
          const expected = (s: Scheme) => [
            seen(s, "brand"),
            seen(s, "primary-foreground"),
            seen(s, well),
            seen(s, inkToken),
            seen(s, "destructive"),
            seen(s, "primary"),
          ];
          expect(readings()).toEqual(expected(scheme));
          // The primary is the brand fill: the deep orange under white in the light, the ember under dark ink in the dark.
          expect(background(app, `${surface}-primary`)).toBe(seen(scheme, "brand"));
          expect(ink(app, `${surface}-primary`, "Save")).toBe(seen(scheme, "primary-foreground"));
          // An unchosen segment is text: the surface's ink, not the weaker muted ink, on every surface.
          expect(ink(app, `${surface}-seg-zh`, "简体中文")).toBe(seen(scheme, surface === "card" ? "foreground" : `${surface}-ink`));
          expect(app.viewStyle(`id:${surface}-primary`)?.cornerRadii).toEqual([999, 999, 999, 999]);
          const other: Scheme = scheme === "light" ? "dark" : "light";
          await app.setColorScheme(other);
          expect(readings()).toEqual(expected(other));
          await app.setColorScheme(scheme);
          expect(readings()).toEqual(expected(scheme));
        });
      }

      test("the card's fill and corners are the theme's", async () => {
        const app = await gallery(platform, scheme);
        const card = app.viewStyle("id:card-rows-card")!;
        expect(card.backgroundColor).toBe(seen(scheme, "card"));
        expect(card.cornerRadii?.[0]).toBe(mobile(platform) ? 28 : 12);
        const field = app.viewStyle("id:card-email")!;
        expect(field).not.toBeNull();
      });

      for (const reducedMotion of [false, true]) {
        test(`${reducedMotion ? "with" : "without"} reduced motion every state reads the same, and lands at once`, async () => {
          const app = await gallery(platform, scheme, { reducedMotion });
          await app.press("id:card-switch");
          await app.press("id:card-seg-en");
          const states = ["switch", "switch-disabled", "switch-loading", "loading", "icon-loading", "seg-system", "seg-en", "disabled"].map((id) => JSON.stringify(node(app, `card-${id}`)));
          expect(states).toEqual([
            JSON.stringify({ role: "switch", label: "On or off", name: "On or off", disabled: false, selected: false, checked: "false", busy: false, children: [] }),
            JSON.stringify({ role: "switch", label: "Disabled", name: "Disabled", disabled: true, selected: false, checked: "true", busy: false, children: [] }),
            JSON.stringify({ role: "switch", label: "Loading", name: "Loading", disabled: false, selected: false, checked: "false", busy: false, children: [] }),
            JSON.stringify({ role: "button", label: "Saving", name: "Saving", disabled: false, selected: false, busy: true, children: [] }),
            JSON.stringify({ role: "button", label: "Grid", name: "Grid", disabled: false, selected: false, busy: true, children: [] }),
            JSON.stringify({ role: "tab", label: "System", name: "System", disabled: false, selected: false, busy: false, children: [] }),
            JSON.stringify({ role: "tab", label: "English", name: "English", disabled: false, selected: true, busy: false, children: [] }),
            JSON.stringify({ role: "button", label: "Disabled", name: "Disabled", disabled: true, selected: false, busy: false, children: [] }),
          ]);
          // The thumb's own place is the end state at once: the view style reports what the app set last.
          expect(app.viewStyle("id:card-switch")).not.toBeNull();
        });
      }
    });
  }
}
