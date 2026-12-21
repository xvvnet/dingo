// `nsh test` for the motion conventions (src/ui/motion.ts): the tokens, the classes that carry their own
// reduced-motion variant, and a ticker (the waveform's pulse) that follows the setting as the user changes it.
// `MotionHarness.tsx` stands in for the app: two tickers, one under the host's own setting, one under a flipped one.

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
    expect(DURATION.standard).toBeLessThan(DURATION.pulse);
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
