// The light on the waveform's baseline while the tunnel comes up: a warm glow that flows toward "now", for as long as
// connecting takes. It says that something is under way and nothing about data: it is symmetrical, it stays on the
// baseline, and it never takes the shape of a rate.
//
// Two lights run the same course half a cycle apart. Each comes up and dies away as sin², so the two strengths always
// add up to one: the glow is as bright at any moment as at any other, and the cycle has no seam to see, however long it
// runs. A light is an ellipse that fits inside the chart along its whole course, so nothing ever cuts it off.
//
// It costs nothing at rest: the ticker runs while the tunnel is connecting and until the light has died away.

import { computed, type Accessor, type CanvasRenderingContext2D } from "nsh";
import { DURATION, reduced, useTicker } from "./motion";
import { bands } from "./waveMath";

/** How much of the light is there (0 to 1, before easing) and where in its cycle it is (0 to 1). */
export interface Light {
  level: number;
  phase: number;
}

/** No light. Phase 0 is also where it rests under reduced motion: one light, whole, in the middle of the chart. */
export const DARK: Light = { level: 0, phase: 0 };
export const RESTING: Light = { level: 1, phase: 0 };

/** One light's course, in milliseconds: two breaths, so a light sets out with every breath. */
const COURSE = 2 * DURATION.pulse;
/** Redraws of the one small canvas behind the lines, in milliseconds. */
const FRAME = 33;
/** The most one tick moves the light, so it goes on from where it was after a stall or a change of the wall clock. */
const LONGEST_STEP = 100;

/**
 * The light `ms` later, coming up while `on` and dying away while not. It turns round from the level it has (a cancel
 * while it comes up, a retry while it dies away) and keeps flowing meanwhile, so no change of state makes it jump.
 */
export function stepLight(light: Light, on: boolean, ms: number): Light {
  const dt = Math.min(LONGEST_STEP, Math.max(0, ms));
  const by = dt / DURATION.glow;
  const level = on ? Math.min(1, light.level + by) : Math.max(0, light.level - by);
  return level === 0 ? DARK : { level, phase: (light.phase + dt / COURSE) % 1 };
}

/** The light to draw while `on()`, reactive: moving, or resting (there at once and gone at once) under reduced motion. */
export function useConnectingLight(on: () => boolean, isReduced: Accessor<boolean> = reduced): Accessor<Light> {
  const wanted = computed(on);
  // Read once the page is up, when `moving` below is there: what is lit keeps the clock going, and the clock moves the light.
  const tick = useTicker(() => moving(), FRAME, isReduced);
  let last = 0;
  const light = computed((before: Light | undefined): Light => {
    const at = tick();
    const ms = at - last;
    last = at;
    if (isReduced()) return wanted() ? RESTING : DARK;
    return stepLight(before ?? DARK, wanted(), ms);
  });
  // A memo, so the ticker starts and stops with it and not with each change of the level.
  const moving = computed(() => wanted() || light().level > 0);
  return light;
}

/** Where the lights are on a chart `w` by `h`: their centers and strengths, and the radii they share. */
export function lightsAt(phase: number, w: number, h: number): { base: number; rx: number; ry: number; lights: { x: number; strength: number }[] } {
  const { base } = bands(h);
  const rx = Math.min(120, w * 0.3);
  const ry = Math.max(0, Math.min(rx, base, h - base - 1));
  const lights = [phase, (phase + 0.5) % 1].map((p) => ({ x: rx + (w - 2 * rx) * p, strength: Math.sin(Math.PI * p) ** 2 }));
  return { base, rx, ry, lights };
}

/** The glow's strength at equal steps from its middle to its rim, (1 - r)²: it reaches nothing without an edge to see. */
export const FALLOFF = [1, 0.5625, 0.25, 0.0625, 0] as const;

/** The light's colors: the glow's at each step of `FALLOFF`, and the line's with its own hue at no strength to fade to. */
export interface LightInk {
  connecting: readonly string[];
  connectingLine: string;
  connectingLineClear: string;
}

/** Draws the light: behind the chart's lines and labels, so both stay readable through it. */
export function drawLight(cx: CanvasRenderingContext2D, light: Light, w: number, h: number, ink: LightInk) {
  if (light.level <= 0 || w <= 0) return;
  const { base, rx, ry, lights } = lightsAt(light.phase, w, h);
  if (ry <= 0) return;
  const level = light.level * light.level * (3 - 2 * light.level);
  for (const { x, strength } of lights) {
    const alpha = level * strength;
    if (alpha < 0.004) continue;
    cx.save();
    cx.globalAlpha = alpha;
    cx.translate(x, base + 0.5);
    // The line keeps its own thickness; only the glow is flattened into an ellipse.
    const line = cx.createLinearGradient(-rx, 0, rx, 0);
    line.addColorStop(0, ink.connectingLineClear);
    line.addColorStop(0.5, ink.connectingLine);
    line.addColorStop(1, ink.connectingLineClear);
    cx.fillStyle = line;
    cx.fillRect(-rx, -0.75, 2 * rx, 1.5);
    cx.scale(1, ry / rx);
    const glow = cx.createRadialGradient(0, 0, 0, 0, 0, rx);
    ink.connecting.forEach((color, i) => glow.addColorStop(i / (ink.connecting.length - 1), color));
    cx.fillStyle = glow;
    cx.fillRect(-rx, -rx, 2 * rx, 2 * rx);
    cx.restore();
  }
}
