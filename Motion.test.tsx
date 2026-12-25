// `nsh test` for the motion conventions (src/ui/motion.ts): the tokens, the classes that carry their own
// reduced-motion variant, and a ticker (the waveform's pulse) that follows the setting as the user changes it.
// `MotionHarness.tsx` stands in for the app: two tickers, one under the host's own setting, one under a flipped one, and
// the waveform's connecting light.

import { describe, expect, open, test } from "nsh/test";
import { DURATION, EASING, MOTION, reduced, settle } from "./src/ui/motion";

type App = Awaited<ReturnType<typeof open>>;

/** The number the harness shows after `label`: "host ticks: 7" is 7. */
function count(app: App, label: string): number {
  const text = app.texts().find((s) => s.startsWith(`${label}: `));
  return Number(text?.slice(label.length + 2));
}

async function harness(reducedMotion: boolean) {
  const app = await open("./MotionHarness.tsx", { platform: "ios", width: 390, height: 844, reducedMotion, clock: {} });
  await app.waitFor("id:flip");
  app.clock!.pause();
  return app;
}

describe("the tokens", () => {
  test("durations are ordered, and none under reduced motion means none at all", () => {
    expect(DURATION.instant).toBe(0);
    expect(DURATION.instant).toBeLessThan(DURATION.quick);
    expect(DURATION.quick).toBeLessThan(DURATION.standard);
    expect(DURATION.standard).toBeLessThan(DURATION.glow);
    expect(DURATION.glow).toBeLessThan(DURATION.pulse);
    expect(settle(DURATION.standard, () => false)).toBe(220);
    expect(settle(DURATION.standard, () => true)).toBe(0);
    expect(EASING.enter).toBe("easeOut");
    expect(typeof reduced).toBe("function");
  });

  test("every class that moves carries its own reduced-motion variant", () => {
    for (const classes of Object.values(MOTION)) {
      const words = classes.split(" ");
      const moving = words.filter((w) => /^(motion-safe:)?(transition|animate-)/.test(w));
      expect(moving.length).toBeGreaterThan(0);
      // An animation plays only under `motion-safe:`; a transition is switched off by `motion-reduce:transition-none`.
      for (const w of moving) {
        if (w.startsWith("transition")) expect(words).toContain("motion-reduce:transition-none");
        else expect(w.startsWith("motion-safe:animate-")).toBe(true);
      }
    }
  });
});

describe("the ticker", () => {
  test("it ticks while the user has not asked for less motion", async () => {
    const app = await harness(false);
    expect(app.texts()).toContain("host reduced: false");
    await app.clock!.runFor(1000);
    expect(count(app, "host ticks")).toBeGreaterThanOrEqual(8);
    expect(count(app, "flip ticks")).toBeGreaterThanOrEqual(8);
  });

  test("it does not start when the host already asks for less motion", async () => {
    const app = await harness(true);
    expect(app.texts()).toContain("host reduced: true");
    await app.clock!.runFor(1000);
    expect(count(app, "host ticks")).toBe(0);
    // The flipped setting is the test's own, still off: that ticker runs, so the quiet above is the setting's.
    expect(count(app, "flip ticks")).toBeGreaterThanOrEqual(8);
  });

  test("it stops when the setting turns on, starts again when it turns off, and rests while the page sleeps", async () => {
    const app = await harness(false);
    await app.clock!.runFor(500);
    const before = count(app, "flip ticks");
    expect(before).toBeGreaterThanOrEqual(4);

    await app.press("id:flip");
    await app.clock!.runFor(50);
    const stopped = count(app, "flip ticks");
    await app.clock!.runFor(1000);
    expect(count(app, "flip ticks")).toBe(stopped);

    await app.press("id:flip");
    await app.clock!.runFor(1000);
    const resumed = count(app, "flip ticks");
    expect(resumed - stopped).toBeGreaterThanOrEqual(8);

    await app.press("id:sleep");
    await app.clock!.runFor(50);
    const asleep = count(app, "flip ticks");
    await app.clock!.runFor(1000);
    expect(count(app, "flip ticks")).toBe(asleep);
  });
});

describe("the connecting light", () => {
  const level = (app: App) => count(app, "light level");
  const phase = (app: App) => count(app, "light phase");
  const draws = (app: App) => count(app, "light draws");

  test("it flows for as long as connecting takes, dies away after it, and then nothing redraws", async () => {
    const app = await harness(false);
    await app.clock!.runFor(1000);
    expect(draws(app)).toBe(0);

    await app.press("id:connect");
    await app.clock!.runFor(200);
    expect(level(app)).toBeGreaterThan(0);
    expect(level(app)).toBeLessThan(1);
    // Well past the usual three or four seconds it is as bright, and still moving.
    for (let i = 0; i < 12; i += 1) {
      const before = phase(app);
      await app.clock!.runFor(1000);
      expect(level(app)).toBe(1);
      expect(phase(app)).not.toBe(before);
    }

    await app.press("id:connect");
    await app.clock!.runFor(200);
    expect(level(app)).toBeGreaterThan(0);
    expect(level(app)).toBeLessThan(1);
    await app.clock!.runFor(600);
    expect(level(app)).toBe(0);
    const rested = draws(app);
    await app.clock!.runFor(5000);
    expect(draws(app)).toBe(rested);
  });

  test("tried again while it dies away, it comes back from where it was", async () => {
    const app = await harness(false);
    await app.press("id:connect");
    await app.clock!.runFor(1000);
    await app.press("id:connect");
    await app.clock!.runFor(200);
    const dimmed = level(app);
    const at = phase(app);
    expect(dimmed).toBeGreaterThan(0.2);
    await app.press("id:connect");
    await app.clock!.runFor(66);
    expect(level(app)).toBeGreaterThan(dimmed);
    expect(level(app) - dimmed).toBeLessThan(0.3);
    expect(phase(app) - at).toBeLessThan(0.05);
  });

  test("under reduced motion it is there at once, still, and gone at once; the setting is followed while it shows", async () => {
    const app = await harness(false);
    await app.press("id:flip");
    await app.press("id:connect");
    await app.clock!.runFor(50);
    expect([level(app), phase(app)]).toEqual([1, 0]);
    const still = draws(app);
    await app.clock!.runFor(3000);
    expect(draws(app)).toBe(still);
    // Turned off while connecting: it moves on from where it rested.
    await app.press("id:flip");
    await app.clock!.runFor(500);
    expect(level(app)).toBe(1);
    expect(phase(app)).toBeGreaterThan(0.1);
    // And on again: it rests, and goes at once with the connection.
    await app.press("id:flip");
    await app.press("id:connect");
    await app.clock!.runFor(50);
    expect(level(app)).toBe(0);
  });
});
