// The app's motion conventions: how long things move, how they ease, and what each of them does when the user asks for
// less motion (iOS "Reduce Motion", Android "Remove animations", the desktop's and the browser's own settings).
//
// Motion here is decoration or feedback, never information: every state reads the same with all of it off. So the rules
// are few and the same everywhere:
//   - Durations and easings come from `DURATION` and `EASING`; a screen does not pick its own numbers.
//   - A transition or a keyframe animation in a class comes from `MOTION`, which carries its own reduced-motion
//     variant (`motion-reduce:` / `motion-safe:`), so the host follows the setting live, with nothing to subscribe to.
//   - What runs in code (a timer that redraws, a window that resizes animated) asks `reduced()`, which is NSH's
//     `reduceMotion()` itself: reactive, so an effect that reads it starts or stops when the user changes the setting.
//     Nothing here reads the setting once and keeps it, and nothing guesses it from `matchMedia`, which the native hosts
//     do not have.
// The page-by-page list of what moves, and what it does under reduced motion, is in DESIGN.md.

import { effect, reduceMotion, signal, type Accessor } from "nsh";

/** How long motion takes, in milliseconds. */
export const DURATION = {
  /** A state that changes on the spot (reduced motion lands here). */
  instant: 0,
  /** A control answering a press or a state change: a switch, a color. */
  quick: 150,
  /** Something arriving or leaving: a notice. */
  standard: 220,
  /** A light coming up or dying away: it has no edge to follow, so it takes longer than a thing that moves. */
  glow: 480,
  /** One breath of an idle light or halo. */
  pulse: 1600,
} as const;

/** How motion eases: things arrive slowing down, leave speeding up, and change in place both ways. */
export const EASING = {
  standard: "easeInOut",
  enter: "easeOut",
  exit: "easeIn",
} as const;

/**
 * Classes for motion, each whole (the class scanner reads them as written) and each with its reduced-motion variant:
 * a transition is instant, an animation does not play, and the end state is the same either way.
 */
export const MOTION = {
  /** A color that changes with state (150 ms, easing out). */
  colors: "transition-colors duration-150 ease-out motion-reduce:transition-none",
  /** A part that slides with state, such as a switch's thumb (150 ms, easing out). */
  transform: "transition-transform duration-150 ease-out motion-reduce:transition-none",
  /** A light that breathes while something is under way; still under reduced motion. */
  pulse: "motion-safe:animate-pulse",
} as const;

/** Whether the user asks for less motion (reactive, and the host's own answer on every platform). */
export const reduced: Accessor<boolean> = reduceMotion;

/** A duration for what runs in code: none under reduced motion. Reads the setting, so call it where a change should show. */
export function settle(ms: number, isReduced: Accessor<boolean> = reduced): number {
  return isReduced() ? DURATION.instant : ms;
}

/**
 * A clock that ticks (with `Date.now()`, every `every` ms) while `active()` holds and the user has not asked for less
 * motion; for what redraws only to move. It stops when the setting turns on and starts again when it turns off, and the
 * value it holds is stale while stopped: whoever reads it also reads `reduced()`, and draws the resting state then.
 */
export function useTicker(active: () => boolean, every: number, isReduced: Accessor<boolean> = reduced): Accessor<number> {
  const tick = signal(0);
  effect(() => {
    if (!active() || isReduced()) return;
    const timer = setInterval(() => tick.set(Date.now()), every);
    return () => clearInterval(timer);
  });
  return tick;
}
