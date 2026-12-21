# Dingo design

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
