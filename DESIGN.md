# Dingo design

This file says how Dingo's interface is built, so a page is made the same way each time. Two things are kept apart:
**conventions** (how a page is written) and **status** (how much of the app already follows them, see [Status](#status)).
Where the two differ, the code is the truth and this file is the thing to fix.

## Theme tokens

`src/ui/theme.json` is the only place a color or a measure is written. `nsh.json`'s `"theme"` points at it, so NSH
publishes it to every host; `src/ui/palette.ts` reads the same file for what a class cannot reach (a canvas, a native
menu, a test). It has three tables: `theme` (the same in both appearances: brand ember, spacing, radii, type, touch,
`column-max`), and `light` and `dark` (every other role, with the same names in both).

| Role | Tokens | Use |
| --- | --- | --- |
| Page and card | `background`, `card`, `popover`, `foreground`, `border`, `fill` | `bg-card`, `text-foreground`, `border-border` |
| Secondary ink | `muted-foreground` (text), `placeholder` (text), `faint` (not text) | See [contrast](#light-dark-and-contrast) |
| Brand | `primary` (link, chosen, focused; text), `brand` (ember fill), `primary-foreground`, `primary-soft`, `ring` | Ink on `brand` is `primary-foreground` |
| State | `success`, `warning`, `info`, `destructive` | `text-success`, `text-destructive` |
| Data | `down`, `up`, `live`, `chart-1`..`chart-5` | A chart's series, never a surface |
| Live card | `live-*` | Mostly aliases of the page's own tokens |
| Segment, switch | `track`, `thumb`, `thumb-edge`, `thumb-ink` | |
| Surfaces | `glass-*`, `paper-*` (adaptive), `glass-dark-*`, `glass-light-*`, `paper-light-*`, `paper-dark-*` (fixed) | `surface`, `ink`, `muted`, `faint`, `line`, `well` of each |
| Measures | `space-*`, `radius-*`, `type-*` (with `-leading`), `touch-*`, `segment-height`, `column-max` | Points, written as `px` |
| Ember | `brand-deep`, `brand-mid`, `brand-light`, `cold` | Decorative: carries no text, is not asked for a ratio |

Rules:

- A page takes a token in one of three ways, by what it draws: a **class** (`bg-card`, `text-up`, `p-(--space-page)`),
  a **typed accessor** from `src/ui/tokens.ts` (`colors()`, `status()`, `traffic()`, `glass()`, `paper()`, `segment()`;
  reactive, so an effect or `computed` that reads one repaints with the appearance), or **plain data** (`SPACE`,
  `RADIUS`, `FONT_SIZE`, `LEADING`, `TOUCH`, `EMBER`, `SERIES`, `STATUS`, `value(scheme, name)`) for code that runs
  before the first frame and for tests. `src/mobile/theme.ts` names the phone's roles and `TYPE` classes over the same.
- No page writes its own hex or `rgba()` for a role the theme has. A new color or measure is added to `theme.json` in
  **both** appearances (`Theme.test.tsx` fails when one lacks a name), then used by name.
- Spacing is the 4-point grid (`SPACE`); corners are concentric (`concentric(outer, inset)`: card 28, control 12, thumb
  10), and buttons and badges are capsules (`RADIUS.pill`). Type is named by role, not by number (`TYPE`, `FONT_SIZE`).
- Nothing calls `setColorScheme`: the appearance is the system's, followed live on the phone, the window and the menu
  bar panel. `applyTheme()` and `applyMobileTheme()` repeat what `nsh.json` declares and change nothing.

## Components and Gallery

`src/ui/controls/` is the one set of controls: `Button` and `IconButton` (variants `primary`, `secondary`, `text`,
`danger`), `Card` and `Section`, `Row`, `Segmented`, `Switch`, `TextInput`, and the desktop's `ConfirmDialog` with
`DialogText`. They are built on `nsh/base`, so presses, Space and Return, focus, disabled and busy states and
screen-reader roles are the native ones; what they add is the look, from tokens only.

- A control never writes a color or a measure. Fills and edges are token classes; inks come from `colors()`, `glass()`
  or `paper()` through `inkOf(surface)` in `controls/base.ts`.
- A control takes a `surface` (`card`, `glass` or `paper`) and follows it. A page that sits on a surface says so; it does
  not recolor a control.
- Motion in a control is `MOTION` from `src/ui/motion.ts` (see [Motion](#motion)).
- A new state or control is added to `src/ui/Gallery.tsx` and its test ids to `Gallery.test.tsx`, so it is seen on all
  three surfaces, four platforms (iOS, Android, macOS, Windows), both appearances, with and without reduced motion.
- The Gallery is development only: no page imports it, so none of it is in a build. Show it with
  `nsh run GalleryHarness.tsx`. `src/ui/ThemeHarness.tsx` is the theme tests' harness for the tokens.
- The phone's own confirmations are the system's `AlertDialog`; `ConfirmDialog` is the desktop's. Its first focus is
  Cancel, Escape and the backdrop cancel (ignored while `pending`), and the confirm action sends once.

## Icons

- One family: Lucide, as SVG `data:` URIs drawn with `currentColor` on the 24-point grid (`src/ui/icons/lucide.ts`,
  ISC license in `LICENSE-lucide`). Only the icons used are there; add one by copying its line from nsh-icon-lucide,
  by the same name. `Icon.test.tsx` checks the format.
- Draw with `<Icon icon={Lucide.Settings} size color />` (`src/ui/icons/Icon.tsx`). Sizes are points (default 16);
  `color` is given, as an image takes none from its text; `strokeWidth` changes only the line width.
- Icons are drawn, never typed: no `✕`, `✓`, `›`, `↗` or emoji standing in for one (a clear or close mark is `Lucide.X`).
  What stays typed is text: the `↑` and `↓` that head a rate or a byte count (`formatRate`, the tray's menu and tooltip
  lines, a reading's screen-reader text), `×` in a repeat count and `→` in a link's name.
- With a `label` an icon is an image of that name to screen readers. Without one it is decorative and hidden from them:
  right when text beside it says the same, wrong for an icon-only button (which takes its `label` on the button itself).
- The Dingo mark (`DingoMark`) and the tray icons (`src/assets/tray-*.svg`) are images, not Lucide.

## Focus and touch

Focus:

- Every pressable and every field shows the ring on keyboard focus: `RING` (`focus-visible:ring-2
  focus-visible:ring-ring`). A page that builds its own pressable writes the same two classes with the `ring` token, not a
  color of its own.
- A field's edge turns `border-ring` when focused and `border-destructive` with an error. Its label is its
  accessibility label and its error is read after it as its description.
- Return moves on or submits: `returnKey` is `next`, `go` or `done`. A refused submit sends nothing and puts the focus on
  the field to fix. `Focus.test.tsx` has the walks for sign-in, the change-service page and setup.
- Dialogs keep Tab inside and hand the focus back on close (NSH does this natively).

Touch:

- The least pressed target is 44 pt on iOS and 48 dp on Android (`touchTarget()`, `TOUCH_TARGET`); `TOUCH.min` stays 44,
  `TOUCH.button` 50, a segment 30. A desktop's pointer is exact, so desktop controls are compact (a regular button 32
  high, a compact one 24, a switch 24).
- A control smaller than a finger keeps its look and takes the rest as press area: `hitSlop` from `slop(visual)` or
  `touchSlop(w, h)`, never a larger drawing. Keep the visible edges of neighbors at least `SPACE.compact` apart, since
  their slops may overlap.
- A text input, row, tab or full button on a phone is at least that tall on its own.

## Light, dark and contrast

- Both appearances are first class: every token exists in `light` and `dark`, and every page is looked at in both.
  Dark is not light inverted: the accent is a deep orange `#C7370F` in the light and a lighter coral `#FF6B47` in the
  dark, each 4.5:1 as text, and `primary-foreground` is white in the light and dark ink in the dark.
- Contrast follows WCAG 2.2, on the ground the pair is really drawn on (a translucent ink or fill is composited over what
  is behind it): text 4.5:1; large text (24 px, or 18.7 px bold, and over) 3:1; what is not text but must be seen (a
  chevron, a focus ring, a chart's bars, an unchosen radio) 3:1.
- So: `muted-foreground`, `placeholder` and every state's text are text, 4.5:1 on the page, a card and a field. `faint` is
  3:1 and only for what is not text; a hint or help line is `muted`. On glass and paper, `ink` and `muted` are 4.5:1 and
  `faint` 3:1, over the backdrop each is made for.
- There is no separate increased-contrast mode: the tokens already carry the ratios above in both appearances, and no
  code reads the system's contrast setting.
- The live blue is a data series that is also written on a chip over its own wash (`liveWash`, `LIVE_WASH` = 14% of
  `live` in `ui/heat`, used by the phone's flow pages and the desktop flow page alike): it is `#2A649E` in the light and
  `#8FDCFF` in the dark, and the chip is 4.5:1 or better on the page and on a card in both appearances (4.54:1 over the
  light wash on the page `#F2F2F7`, 5.03:1 on a card; 11.09:1 and 8.05:1 in the dark). The desktop flow page follows the
  system's appearance like the phone's, so its partial chip and the live time of an open connection read the same ratios
  on its sheet (`background`) and its cards (`card`) in each appearance.
- A heat cell's number is white over the ramp's deep end and near-black brown (`#0A0402`) over its pale end, whichever
  reads better on the cell's own fill: 4.5:1 or better along the whole ramp.

## Platform exceptions

Platforms differ only where the platform itself asks it. Everything else, including the tokens, is shared.

- **Touch:** 44 on iOS, 48 on Android, none on a desktop (above).
- **Surfaces:** none are fixed by platform. The desktop window, its pages (the flow page included: its sheet is `page`,
  its cards `card`, its inks the adaptive `paper-*` family), the menu bar panel and the phone's pages follow the system's
  light or dark appearance, live. The fixed families (`glass-dark-*`, `glass-light-*`, `paper-light-*`, `paper-dark-*`,
  `fixed.*`) are for a surface that is one of them whatever the appearance; no desktop page needs one now (see
  [Status](#status)).
- **Navigation, tab bar, pushed pages, the scanner dialog and the phone's confirmations** are the system's own
  (`nsh/mobile`, `AlertDialog`), including their motion. Dingo skins them with the theme and does not rebuild them.
- **Desktop panels:** the menu bar panel is shown and hidden by the system; the window resizes to its page.
- **Type and density:** a phone uses the system's grouped, large-corner style (`SPACE.page`, `RADIUS.card`, 17 pt
  headline); a desktop is denser (`FONT_SIZE.caption`, a 32 pt control).
- **Tray icons** are separate assets per platform (`src/assets/tray-*.svg` for macOS, `tray-win-*.svg` for Windows).
- A new exception is written here with its reason, not left as a bare `platform.os` check.

## Interface text

All four clients (iOS, Android, macOS, Windows) follow the same copy rules in Simplified Chinese and English. The text lives in `locales/mobile.yml` for the phones and `locales/app.yml` for the desktops; neither language gets a longer explanation than the other.

- **Sign-in:** the page carries no standing privacy explanation, only a link to the public privacy notice (`PRIVACY.md`). Do not add a hosted-instance explanation, a paragraph about what is uploaded, or a separate consent dialog before sign-in. Keep the fingerprint check: a new or changed service key is shown in full and confirmed before the account is sent, and the service fingerprint stays visible in settings.
- **Business pages:** remove helper text that explains why a feature exists or what it is for, and remove prompts that repeat the button or action.
- **Empty states:** one short sentence. Say what is missing or what will appear here; do not add instructions or marketing.
- **Consequences:** a confirmation or warning states only what the action will do (for example, changing the service signs out and disconnects; signing out disconnects and revokes the device; restarting for an update interrupts the VPN).
- **Status:** short, specific progress, success and failure text. The result is visible without a generic filler line.
- **Screen readers:** keep the complete accessible name and hint even when the visible text is shortened. The name says what the control does and the hint says what happens next; do not trim them to match the visible label. Keep alert and live-region roles for errors and status.

## Verification

A change to a token, a control, an icon or a page is checked by what the tests can say and by looking:

1. `nsh check`, then `nsh test` (CI runs both before a release); while working, `nsh test <file>` or
   `nsh test --filter <name>`.
2. `Theme.test.tsx`: both appearances name the same tokens; every token resolves; classes, typed tokens and plain data
   agree and follow a live appearance change on macOS and Windows; every contrast pair above; touch sizes and `hitSlop`;
   concentric corners and the type scale. It runs headless and as `nsh test Theme.test.tsx --target macos`;
   `ThemeHeadless.test.tsx` holds the same token flip on iOS and Android and the pages' flip through a fake native
   module, which synthetic platforms and modules keep headless-only. `MobileTheme.test.tsx` does the phone's pages.
3. `Gallery.test.tsx`: every control in every state on every surface, platform and appearance, with and without reduced
   motion; press, keyboard, disabled and busy, and screen-reader names. `Focus.test.tsx`, `Icon.test.tsx` and
   `Motion.test.tsx` cover focus order, the icon format, and the motion rules.
4. Look at it: `nsh run GalleryHarness.tsx` (or the page) in light and dark, with Reduce Motion on, on a phone and a
   desktop. Tests do not hit-test `hitSlop` or judge a layout; that is checked by eye.

A page that adds a color, size or motion adds the test that would have caught its absence.

## Status

What the sections above say is the design goal. This is what the code does now, and it changes while the pages are moved
over, so check `git log` before relying on it.

| Area | State |
| --- | --- |
| `theme.json`, tokens, palette, both appearances, contrast tests | Done. |
| Controls and Gallery, tested on 4 platforms x 2 appearances | Done. The desktop pages use them (`Segmented`, `TextInput`, `Button`, `Switch`, `IconButton`, `Row`, `Card`, `ConfirmDialog`), and the phone's `src/mobile/parts.tsx` re-exports `Card`, `Section`, `Row` and `Segmented` (`ServiceFields.tsx`, `Login.tsx` use `Button` and `TextInput`). |
| Icons | Done. Lucide is in the phone's pages, the controls, the desktop's toolbar and caption buttons, and the cross of the desktop flow page's step chips, of the rate chart's selection chip, and of the phone's flow chips and search clear button. No typed `✕`, `✓`, `›` or `↗` is left; the `↑` and `↓` in rate readings are text. `src/ui/glyphs.tsx` keeps only the app's mark. |
| Phone pages | Take their roles and type from `src/mobile/theme.ts` over the tokens; migration to `src/ui/controls` is in progress. |
| Desktop pages | The window's glass, the toolbar, the overview, settings, sign-in, setup, the restart prompt and the **flow page** follow the system's light or dark appearance live, from the tokens and the shared controls (`Segmented`, `TextInput`, `Button`, `Switch`, `IconButton`). The flow page's sheet is `page`, its cards `card`, its inks the adaptive `paper-*` family and its live blue `traffic().live`; the toolbar over it is the `paper` surface, and the status light and connect switch read the same tokens as on the glass. A step's chip is the paper's ink over `primary-soft` (the accent as text is 4.25:1 there in the light), with the accent only on its cross. The search field sits on a plate of the card's color, where its placeholder holds 4.5:1. The few literals left are the Windows caption close button's red and its white glyph, which the system's own close button draws too. `desktop.tsx` and `tray.tsx` use the tokens. |
| Charts (`ui/Wave.tsx`, `flow/`, `ui/heat.ts`) | The desktop flow graph is drawn from `graphTheme` (`onSurface` over `LIGHT` or `DARK` with the paper's inks and the card's color) and draws again when the appearance changes, as the phone's does. Heat numbers (`heatInk`) follow their cell's own fill in both appearances; the desktop flow page has no heat map. The ember ramp, the series' bar tints (`flow/model.ts`'s warm and cool lists, lifted on the dark card by `LIFT`), `ui/heat.ts`'s ramp stops and the rate chart's amber pair and light-sheet download text (`ui/Wave.tsx`) remain chart-only literals, by design. |
| Increased-contrast mode | Not built (see above). |
| Interface text | The rules above are the target. The 1.7.0 desktop sign-in still shows the standing upload notice, mobile sign-in still shows a one-time consent alert, and some business pages still carry purpose-explaining footers or helper lines. |
| Motion | Done, listed page by page below. |

The mobile, desktop and chart migrations are running in parallel. Each moves a page onto the tokens, adaptive surfaces
and controls and updates its row here, in the same change.

## Motion

Motion is decoration or feedback, never information: every state reads the same with all of it off. Durations, easings
and the classes that move come from `src/ui/motion.ts`; a page does not pick its own. Under the system's reduced-motion
setting (iOS Reduce Motion, Android Remove animations, the desktops' and the browser's own) things that move land where
they end at once, and nothing is read once and kept: a change of the setting shows without restarting the app.

### Page by page

What moves on each page, and what it does under reduced motion.

| Page | What moves | Reduced motion |
| --- | --- | --- |
| Desktop window, every page | The window grows or shrinks to the page's size, from where it is (`App.tsx`). | It takes the new size at once. |
| Desktop overview | The status light breathes while the tunnel is connecting or disconnecting (`motion-safe:animate-pulse`). The connect switch's track changes color and its thumb slides (150 ms, easing out). The waveform's live head has a halo that pulses on a 1.6 s cycle while the tunnel is up and a live range is shown. | The light is steady, the switch changes at once, and the halo rests at its smallest size: the timer that redraws it stops, and starts again when the setting is turned off. |
| Desktop traffic flow | Nothing. | Same. |
| Desktop settings, sign-in, setup | Nothing: hover and pressed states change color or opacity without a transition. | Same. |
| Menu bar panel | Nothing. The panel is shown and hidden by the system. | Same. |
| Mobile overview | The status light and the connect switch, as on the desktop overview. The waveform's halo, as above. | As on the desktop overview. |
| Mobile notices (every tab, and the sign-in page) | A notice drops in from under the status bar (`fadeInDown`, 220 ms, easing out). It leaves without motion. | It appears in place at once (the motion lands where it ends). |
| Mobile flow, settings and their detail pages | Pages pushed on a tab's navigation stack slide in and out, as the system does it. | The system's own: it follows the setting. |
| Mobile scanner | The full-screen dialog is presented as the system does it. | The system's own. |

### Reduced motion, in code

- Classes that move are `MOTION.colors`, `MOTION.transform` and `MOTION.pulse`; each carries its own `motion-reduce:` or
  `motion-safe:` variant, which the host follows live.
- Code that moves things (a timer that redraws, a window that resizes animated) reads `reduced()`, which is NSH's
  `reduceMotion()`: reactive, so an effect that reads it starts or stops with the setting. `useTicker` is the one
  clock for redrawing only to move. `matchMedia` is not used: the native hosts do not have it.
- Motions made with `createMotion` follow the setting on their own and take their duration and easing from `DURATION`
  and `EASING`. None here carries meaning the user needs, so none plays with `ignoreReduceMotion`.
