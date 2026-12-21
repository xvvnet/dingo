// `nsh test` for which answers of native may change what the client shows: answers that come in any order,
// from before a session change, or that repeat what is already shown. First the rules on their own (src/replies.ts,
// src/readings.ts, the lists in src/telemetry.ts), then the iPhone client opened against a fake native whose answers
// the test holds back and releases in the order it chooses. Every address and account here is synthetic.

import { beforeEach, describe, expect, open, test } from "nsh/test";
import { baselineId, parseFlows, parseHours, readLists, scopeOf, type Held } from "./src/readings";
import type { NativeControlErrorKind } from "dingo-native";
import { createGate, isPermanent, reuse, shallowEqual, stampOf } from "./src/replies";
import { flows, hourly, record, resetTelemetry, series } from "./src/telemetry";

const stamp = (requestId: number, sessionEpoch = 0, errorKind: NativeControlErrorKind | null = null) => ({ requestId, sessionEpoch, errorKind });

describe("the order of replies", () => {
  test("ids and epochs that are missing or not whole numbers read as not said", () => {
    expect(stampOf({})).toEqual(stamp(0, 0));
    expect(stampOf({ requestId: 0, sessionEpoch: -3, errorKind: "" })).toEqual(stamp(0, 0));
    expect(stampOf({ requestId: 1.5, sessionEpoch: "7", errorKind: 4 })).toEqual(stamp(0, 0));
    // A kind this client does not know (a newer native, or a name from the prototype chain) is not said either.
    expect(stampOf({ requestId: 2, sessionEpoch: 1, errorKind: "futureKind" })).toEqual(stamp(2, 1));
    expect(stampOf({ requestId: 2, sessionEpoch: 1, errorKind: "constructor" })).toEqual(stamp(2, 1));
    expect(stampOf({ requestId: 12, sessionEpoch: 3, errorKind: "network" })).toEqual(stamp(12, 3, "network"));
  });

  test("an older request never covers a newer one, whichever way it comes", () => {
    const gate = createGate();
    expect(gate.check(stamp(5), "poll", false)).toBe("take");
    gate.commit(stamp(5));
    expect(gate.check(stamp(4), "poll", false)).toBe("drop");
    // The answer to a user action is not thrown away: its error still shows, its state does not.
    expect(gate.check(stamp(4), "action", false)).toBe("keep");
    expect(gate.check(stamp(5), "poll", false)).toBe("take");
    expect(gate.check(stamp(6), "poll", false)).toBe("take");
  });

  test("a reply from before a session change is old, a reply that opens one is not", () => {
    const gate = createGate();
    gate.commit(stamp(3, 7));
    expect(gate.check(stamp(0, 6), "poll", false)).toBe("drop");
    // An action's answer of another session is not shown either: its error would stand against the new account.
    expect(gate.check(stamp(0, 6), "action", false)).toBe("drop");
    expect(gate.check(stamp(0, 6), "action", true)).toBe("drop");
    expect(gate.check(stamp(0, 7), "poll", false)).toBe("take");
    expect(gate.check(stamp(9, 8), "poll", false)).toBe("take");
    expect(gate.commit(stamp(9, 8))).toBe(true);
    expect(gate.commit(stamp(10, 8))).toBe(false);
  });

  test("the first epoch seen is not a change of session", () => {
    const gate = createGate();
    expect(gate.commit(stamp(1, 5))).toBe(false);
  });

  test("a failure that names no session does not replace the state of a known one", () => {
    const gate = createGate();
    gate.commit(stamp(2, 4));
    expect(gate.check(stamp(3, 0), "poll", true)).toBe("keep");
    expect(gate.check(stamp(3, 0), "poll", false)).toBe("take");
    expect(gate.check(stamp(3, 4), "poll", true)).toBe("take");
  });

  test("native saying the session is stale ends a poll and an action alike", () => {
    const gate = createGate();
    expect(gate.check(stamp(1, 0, "staleSession"), "poll", true)).toBe("drop");
    expect(gate.check(stamp(1, 0, "staleSession"), "action", true)).toBe("drop");
  });

  test("an action's late answer of the same session still keeps its error", () => {
    const gate = createGate();
    gate.commit(stamp(8, 4));
    expect(gate.check(stamp(7, 4, "engine"), "action", true)).toBe("keep");
    expect(gate.check(stamp(7, 4, "engine"), "poll", true)).toBe("drop");
    expect(gate.session()).toBe(4);
  });

  test("only what no retry undoes is permanent", () => {
    for (const kind of ["revoked", "expired", "unauthorized", "unconfigured", "invalidRequest"] as const) expect(isPermanent(kind)).toBe(true);
    for (const kind of ["network", "server", "engine", "internal", "cancelled", "staleSession", null] as const) expect(isPermanent(kind)).toBe(false);
  });

  test("replies of a native without ids are all taken, as they always were", () => {
    const gate = createGate();
    for (const origin of ["poll", "action"] as const) {
      expect(gate.check(stamp(0), origin, false)).toBe("take");
      expect(gate.check(stamp(0), origin, true)).toBe("take");
    }
    gate.commit(stamp(0));
    expect(gate.check(stamp(0), "poll", true)).toBe("take");
  });

  test("reset forgets what was seen", () => {
    const gate = createGate();
    gate.commit(stamp(50, 9));
    gate.reset();
    expect(gate.check(stamp(1, 1), "poll", false)).toBe("take");
  });
});

describe("lists that did not change", () => {
  test("equal records are equal, any other difference counts", () => {
    expect(shallowEqual({ a: 1, b: "x", c: null }, { a: 1, b: "x", c: null })).toBe(true);
    expect(shallowEqual({ a: 1, b: "x" }, { a: 1, b: "y" })).toBe(false);
    expect(shallowEqual({ a: 1 }, { a: 1, b: undefined })).toBe(false);
    expect(shallowEqual({ a: Number.NaN }, { a: Number.NaN })).toBe(true);
  });

  test("a list equal to the one before is that list; a changed one keeps the items that did not change", () => {
    const same = (a: { n: number }, b: { n: number }) => a.n === b.n;
    const before = [{ n: 1 }, { n: 2 }, { n: 3 }];
    expect(reuse([{ n: 1 }, { n: 2 }, { n: 3 }], before, same)).toBe(before);
    const grown = reuse([{ n: 1 }, { n: 2 }, { n: 3 }, { n: 4 }], before, same);
    expect(grown).not.toBe(before);
    expect(grown[1]).toBe(before[1]);
    expect(grown.length).toBe(4);
    const edited = reuse([{ n: 1 }, { n: 9 }, { n: 3 }], before, same);
    expect(edited[0]).toBe(before[0]);
    expect(edited[1]).not.toBe(before[1]);
    expect(edited[2]).toBe(before[2]);
    expect(reuse([{ n: 1 }], null, same).length).toBe(1);
  });

  test("hours: kept in order, sorted when they are not, one per hour, and the same list again is the same list", () => {
    const HOUR = 3_600_000;
    const raw = [
      { at: 10 * HOUR, uploaded: 1, downloaded: 2 },
      { at: 11 * HOUR, uploaded: 3, downloaded: 4 },
    ];
    const first = parseHours(raw, null)!;
    expect(first).toEqual(raw);
    expect(parseHours(raw.map((h) => ({ ...h })), first)).toBe(first);
    expect(parseHours([raw[1], raw[0], { ...raw[0], uploaded: 7 }, null, { at: 0 }, "x"], null)).toEqual([
      { at: 10 * HOUR, uploaded: 7, downloaded: 2 },
      { at: 11 * HOUR, uploaded: 3, downloaded: 4 },
    ]);
    expect(parseHours(undefined, first)).toBeNull();
    const grown = parseHours([...raw, { at: 12 * HOUR, uploaded: 5, downloaded: 6 }], first)!;
    expect(grown).not.toBe(first);
    expect(grown[0]).toBe(first[0]);
    expect(grown.length).toBe(3);
  });

  test("flows: rows without an id are dropped, repeated rows are the rows already shown", () => {
    const row = (id: string, downloaded = 100) => ({ id, startedAt: 1, endedAt: 0, domain: "a.example", rule: "MATCH", policy: "Proxy", outbound: "n", uploaded: 1, downloaded, count: 1 });
    const first = parseFlows([row("a"), row("b"), { ...row("c"), id: "" }, 7], null)!;
    expect(first.map((f) => f.id)).toEqual(["a", "b"]);
    expect(parseFlows([row("a"), row("b")], first)).toBe(first);
    const moved = parseFlows([row("a"), row("b", 250)], first)!;
    expect(moved).not.toBe(first);
    expect(moved[0]).toBe(first[0]);
    expect(moved[1].downloaded).toBe(250);
  });
});

describe("telemetry that is told the same again", () => {
  beforeEach(() => resetTelemetry());
  const T0 = Date.UTC(2026, 2, 18, 10, 0, 0);
  const HOUR = 3_600_000;
  const hours = () => [
    { at: T0 - HOUR, uploaded: 10, downloaded: 20 },
    { at: T0, uploaded: 30, downloaded: 40 },
  ];
  const rows = () => [{ id: "a", startedAt: 1, endedAt: 0, domain: "a.example", rule: "MATCH", policy: "Proxy", outbound: "n", uploaded: 1, downloaded: 2, count: 1 }];
  const at = (uploaded: number, downloaded: number, extra: Partial<Parameters<typeof record>[0]> = {}) => ({
    account: "me@example.com",
    state: "connected",
    uploaded,
    downloaded,
    connectedAt: T0,
    ...extra,
  });

  test("hours and connections equal to those shown stay the very same lists, while the byte counts and the series go on", () => {
    record(at(0, 0, { hours: hours(), flows: rows() }), T0);
    const shownHours = hourly();
    const shownFlows = flows();
    record(at(1000, 5000, { hours: hours(), flows: rows() }), T0 + 2000);
    expect(hourly()).toBe(shownHours);
    expect(flows()).toBe(shownFlows);
    const points = series();
    expect(points.length).toBe(1);
    expect(points[0].down).toBe(2500);
    record(at(1000, 5000, { hours: hours(), flows: rows() }), T0 + 4000);
    expect(series().length).toBe(2);
    record(at(1000, 5000, { hours: [...hours(), { at: T0 + HOUR, uploaded: 1, downloaded: 1 }], flows: rows() }), T0 + 6000);
    expect(hourly()).not.toBe(shownHours);
    expect(hourly().length).toBe(3);
    expect(flows()).toBe(shownFlows);
  });

  test("hours counted here are made again only when a byte was added", () => {
    record(at(0, 0), T0);
    record(at(0, 1000), T0 + 2000);
    const counted = hourly();
    expect(counted.length).toBe(1);
    record(at(0, 1000), T0 + 4000);
    expect(hourly()).toBe(counted);
    record(at(0, 3000), T0 + 6000);
    expect(hourly()[0].downloaded).toBe(3000);
  });

  test("a new sign-in session starts the traffic over even as the same account on the same service", () => {
    record(at(0, 0, { epoch: 3, hours: hours() }), T0);
    record(at(1000, 6000, { epoch: 3 }), T0 + 2000);
    expect(series().length).toBe(1);
    // Signed in again: the counters start low. Neither a series nor a baseline of the session before may carry over.
    record(at(0, 100, { epoch: 4, connectedAt: T0 + 5000, hours: [] }), T0 + 4000);
    expect(series().length).toBe(0);
    expect(hourly()).toEqual([]);
    record(at(0, 2100, { epoch: 4, connectedAt: T0 + 5000 }), T0 + 6000);
    expect(series().length).toBe(1);
    expect(series()[0].down).toBe(1000);
  });

  test("an epoch that is not said changes nothing", () => {
    record(at(0, 0, { epoch: 3 }), T0);
    record(at(0, 4000, { epoch: 3 }), T0 + 2000);
    record(at(0, 6000), T0 + 4000);
    record(at(0, 8000, { epoch: 0 }), T0 + 6000);
    expect(series().length).toBe(3);
  });

  test("another service, like another account, starts the figures over", () => {
    record(at(0, 0, { scope: "https://one.example", hours: hours() }), T0);
    record(at(0, 4000, { scope: "https://one.example" }), T0 + 2000);
    expect(series().length).toBe(1);
    record(at(0, 4000, { scope: "https://two.example", hours: [] }), T0 + 4000);
    expect(series().length).toBe(0);
    expect(hourly()).toEqual([]);
    // No scope given (the callers that never had one): nothing changes.
    record(at(0, 4000), T0 + 6000);
    expect(series().length).toBe(1);
  });
});

describe("lists native leaves out", () => {
  const HOUR = 3_600_000;
  const hour = { at: 10 * HOUR, uploaded: 1, downloaded: 2 };
  const row = { id: "r1", startedAt: 1, endedAt: 0, domain: "example.org", rule: "MATCH", policy: "Proxy", outbound: "node-a", uploaded: 1, downloaded: 2, count: 1 };
  const scope = scopeOf("me@example.com", "https://dingo.example.com", "key", 3);
  const held: Held = { id: 11, scope };
  const have = () => ({ hours: parseHours([hour], null), flows: parseFlows([row], null) });
  const left = { baseline: 11, reuse: 11 };

  test("a list is left out only for the baseline that was asked with, held, and made for the same sign-in", () => {
    const before = have();
    const quiet = readLists(left, before, 11, held, scope, 3)!;
    // The lists held are handed back as they are: nothing was read, nothing was built.
    expect(quiet.hours).toBe(before.hours);
    expect(quiet.flows).toBe(before.flows);
    expect(quiet.held).toEqual({ id: 11, scope });
    const grown = readLists({ ...left, baseline: 12, flows: [row, { ...row, id: "r2" }] }, before, 11, held, scope, 3)!;
    expect(grown.hours).toBe(before.hours);
    expect(grown.flows!.length).toBe(2);
    expect(grown.flows![0]).toBe(before.flows![0]);
    expect(grown.held!.id).toBe(12);
  });

  test("left out for anything else, it cannot be believed: the reply shows nothing", () => {
    const before = have();
    const other = scopeOf("you@example.com", "https://dingo.example.com", "key", 3);
    for (const [asked, holding, scoped, epoch] of [
      [null, held, scope, 3], // nothing was asked with
      [10, held, scope, 3], // an id that was not asked with
      [11, null, scope, 3], // nothing is held
      [11, { id: 10, scope }, scope, 3], // another one is held now
      [11, held, other, 3], // another account
      [11, held, scopeOf("me@example.com", "https://dingo.example.com", "key", 4), 4], // another sign-in
      [11, held, scope, 0], // no session epoch to scope by
    ] as const) expect(readLists(left, before, asked, holding, scoped, epoch)).toBeNull();
    expect(readLists({ ...left, reuse: "11" }, before, 11, held, scope, 3)).toBeNull();
    expect(readLists(left, { hours: null, flows: before.flows }, 11, held, scope, 3)).toBeNull();
    expect(readLists(left, { hours: before.hours, flows: null }, 11, held, scope, 3)).toBeNull();
  });

  test("an empty list is a list; no list and nothing left out is a native that predates them", () => {
    const before = have();
    const emptied = readLists({ ...left, baseline: 12, flows: [] }, before, 11, held, scope, 3)!;
    expect(emptied.flows).toEqual([]);
    expect(emptied.hours).toBe(before.hours);
    const old = readLists({}, before, null, null, scope, 0)!;
    expect(old.hours).toBeNull();
    expect(old.flows).toBeNull();
    expect(old.held).toBeNull();
  });

  test("a baseline is held only for lists that were read, and only when native says a session", () => {
    const before = have();
    expect(readLists({ baseline: 5, hours: [hour], flows: [row] }, before, null, null, scope, 3)!.held).toEqual({ id: 5, scope });
    expect(readLists({ baseline: 5, hours: [hour], flows: [row] }, before, null, null, scope, 0)!.held).toBeNull();
    expect(readLists({ baseline: 5, hours: [hour] }, before, null, null, scope, 3)!.held).toBeNull();
    expect(readLists({ hours: [hour], flows: [row] }, before, null, null, scope, 3)!.held).toBeNull();
    for (const bad of [0, -1, 1.5, "7", null, Number.NaN, 2 ** 60]) {
      expect(baselineId(bad)).toBeNull();
      expect(readLists({ baseline: bad, hours: [hour], flows: [row] }, before, null, null, scope, 3)!.held).toBeNull();
    }
    expect(baselineId(7)).toBe(7);
  });
});

// ── The client, with native's answers held back ───────────────────────────────────────────────────────────

const URL_ = "https://dingo.example.com";
// Distinct 32-byte public-key fixtures filled with 0x01 and 0x02.
const KEY = "AQEB".repeat(10) + "AQE=";
const OTHER_KEY = "AgIC".repeat(10) + "AgI=";
const ME = "me@example.com";
const IOS = { platform: "ios", width: 390, height: 844, locale: "zh-CN", safeArea: { top: 47, bottom: 34, left: 0, right: 0 }, clock: {} } as const;

/** How often the client reads native while it is in front (`POLL_MS` of src/mobile/App.tsx). */
const POLL_MS = 2000;
/**
 * How much real time one wait for a condition may take before the test fails with a diagnosis. Every condition here
 * is met within milliseconds on an idle machine; the bound only has to outlast a machine under heavy load, so that
 * what ends a wait is the condition, never the time. It is shorter than a test's own limit (30 s), so that a hang
 * is reported with what was asked of native and what was on screen.
 */
const WAIT_MS = 12_000;
/** How often a wait looks at its condition, in real time. */
const LOOK_MS = 4;
/** How long what a failed test left behind is given to end. */
const CLEANUP_MS = 5_000;

type App = Awaited<ReturnType<typeof open>>;
type Patch = Record<string, unknown>;

interface Hand {
  id: number;
  action: string;
  answer(patch?: Patch): void;
  fail(message: string): void;
}

/** Native with ids and epochs. Requests it is told to hold wait until the test answers them, in any order. */
function stamped(initial: Patch = {}) {
  const wire: Record<string, unknown> = {
    configured: true,
    account: ME,
    state: "disconnected",
    uploaded: 0,
    downloaded: 0,
    connectedAt: null,
    revision: 3,
    reporting: false,
    diagnostics: false,
    error: null,
    serverUrl: URL_,
    serverKey: KEY,
    hasDefaultServer: true,
    isCustomServer: false,
    sessionEpoch: 3,
    ...initial,
  };
  let nextId = 1;
  const log: Record<string, unknown>[] = [];
  const holding = new Set<string>();
  /** The held requests no answer was given to yet, in the order they came. */
  let hands: Hand[] = [];
  const scripted: Patch[] = [];
  const snap = (id: number, patch: Patch = {}) => ({ kind: "snapshot", snapshot: { ...wire, requestId: id, ...patch } });
  const request = (req: Record<string, unknown>) => {
    const id = nextId++;
    log.push({ ...req, id });
    if (holding.has(String(req.action))) {
      return new Promise((resolve, reject) => {
        const leave = () => void (hands = hands.filter((h) => h !== hand));
        const hand: Hand = {
          id,
          action: String(req.action),
          answer: (patch) => {
            leave();
            resolve(snap(id, patch));
          },
          fail: (message) => {
            leave();
            reject(new Error(message));
          },
        };
        hands.push(hand);
      });
    }
    // A scripted answer is used once, for the next status request, and changes nothing in native.
    if (req.action === "status" && scripted.length > 0) return snap(id, scripted.shift());
    switch (req.action) {
      case "connect":
        wire.state = "connected";
        wire.connectedAt = Date.now();
        break;
      case "disconnect":
        wire.state = "disconnected";
        wire.connectedAt = null;
        break;
      case "sync":
        wire.revision = Number(wire.revision) + 1;
        break;
    }
    return snap(id);
  };
  return {
    wire,
    log,
    hold: (action: string) => holding.add(action),
    release: (action: string) => holding.delete(action),
    nextStatus: (patch: Patch) => scripted.push(patch),
    /** The requests of `action` held and not answered yet, in the order they came. */
    pending: (action: string) => hands.filter((h) => h.action === action),
    /** Answers everything held, as native would at last: the steps waiting for it can end. */
    drain: () => {
      holding.clear();
      for (const h of [...hands]) h.answer();
    },
    count: (action: string) => log.filter((r) => r.action === action).length,
    /** What native was asked and what it still holds, for the report of a wait that ran out. */
    describe: () => `requests: ${log.map((r) => `#${r.id} ${r.action}`).join(", ") || "none"}\n  held: ${hands.map((h) => `#${h.id} ${h.action}`).join(", ") || "none"}`,
    modules: { "dingo-native": { "Dingo.request": request } },
  };
}

type Native = ReturnType<typeof stamped>;

/**
 * What a test waits with. While native holds a request back, a step that must wait for every request out (a clock
 * move, a press) cannot end before the test answers it, so such a step is started with `go` and not awaited; the
 * test waits for what it needs to see instead, with `wait`, on a condition that names the request that came or the
 * screen that shows it. A step that does end meanwhile is awaited with `step`, which is how the test knows that
 * the app took what it was told. `finish` answers what is still held and lets every step end.
 *
 * No wait here is a stretch of time: the app's clock stands still (see `launch`), so only a step moves it, and a
 * wait ends when its condition holds or fails with a report once `WAIT_MS` of real time went by, whatever the load.
 *
 * The engine and the test hear of each other only while a step runs: an answer given between steps is not taken,
 * and a request the app makes just as a step ends may not reach the test before the next step starts. Two things
 * carry that over, both of them steps that move no time: `reply` and `refuse` start one with every answer they
 * give, and a wait starts one whenever a step ended since the last. Neither is a delay: they end with the
 * condition, and a clock that stands still is not moved by them.
 */
function waits(app: App, native: Native) {
  type Started = { label: string; state: "running" | "ended" | "failed"; error?: unknown };
  const started: Started[] = [];
  const report = (what: string) =>
    `${what}\n  ${native.describe()}\n  steps: ${started.map((s) => `${s.label} (${s.state})`).join(", ") || "none"}\n  on screen: ${app.texts().join(" | ")}`;
  // A step may end before what the app asked of native reached the test, and then nothing would carry it over:
  // whenever a step ended since the last look, the wait starts one more that moves no time.
  let ends = 0;
  let seen = 0;
  const kick = () => {
    if (ends === seen) return;
    seen = ends;
    const end = () => void (ends += 1);
    app.clock!.fastForward(0).then(end, end);
  };
  const wait = async (what: string, condition: () => boolean, bound = WAIT_MS) => {
    const deadline = Date.now() + bound;
    for (;;) {
      const failed = started.find((s) => s.state === "failed");
      if (failed) throw new Error(report(`the step "${failed.label}" failed while waiting for ${what}: ${failed.error instanceof Error ? failed.error.message : String(failed.error)}`));
      if (condition()) return;
      if (Date.now() >= deadline) throw new Error(report(`gave up waiting for ${what} after ${bound} ms`));
      kick();
      await new Promise<void>((resolve) => setTimeout(resolve, LOOK_MS));
    }
  };
  const go = (label: string, step: Promise<void>) => {
    const mine: Started = { label, state: "running" };
    started.push(mine);
    step.then(
      () => {
        mine.state = "ended";
        ends += 1;
      },
      (error) => {
        mine.state = "failed";
        mine.error = error;
        ends += 1;
      },
    );
    return mine;
  };
  const deliver = () => void go("deliver", app.clock!.fastForward(0));
  return {
    wait,
    go: (label: string, step: Promise<void>) => void go(label, step),
    /** Answers a request native holds, and lets the app take the answer. */
    reply: (hand: Hand, patch?: Patch) => {
      hand.answer(patch);
      deliver();
    },
    /** Fails a request native holds (the bridge threw), and lets the app take the failure. */
    refuse: (hand: Hand, message: string) => {
      hand.fail(message);
      deliver();
    },
    step: (label: string, step: Promise<void>) => {
      const mine = go(label, step);
      return wait(`the step "${label}" to end`, () => mine.state === "ended");
    },
    finish: async (bound = WAIT_MS) => {
      native.drain();
      deliver();
      await wait("every step to end once native answered everything", () => started.every((s) => s.state === "ended"), bound);
    },
  };
}

/**
 * Opens the client on a fake native. From then on its clock stands still: time moves only as the test moves it, and
 * the waits (which would move a running manual clock by as many frames as the load makes them take) wait in real
 * time alone. Which poll comes when, and how long an error is held, is then the same on every machine.
 */
async function launch(initial: Patch = {}, prepare: (native: Native) => void = () => {}, platform: "ios" | "android" = "ios") {
  const native = stamped(initial);
  prepare(native);
  const app = await open("./App.tsx", { ...IOS, platform, modules: native.modules });
  app.clock!.pause();
  return { app, native, ...waits(app, native) };
}

async function signedIn(initial: Patch = {}, platform: "ios" | "android" = "ios") {
  const run = await launch(initial, undefined, platform);
  await run.wait("the connect switch", () => run.app.shows("id:connect-toggle"));
  return run;
}

type Run = Awaited<ReturnType<typeof signedIn>>;

/** The moment of the next read: one poll's worth of time at once, so that the timer runs once and no part of the move is left to run behind the test's back. */
const tick = (app: App) => app.clock!.fastForward(POLL_MS);

/**
 * A test that holds native's answers back. Whatever happens in `body`, what native still holds is answered and the
 * steps are let end afterwards, so that a failure is the one error that shows.
 */
function held(name: string, body: (run: Run) => Promise<void>, start: Patch | (() => Promise<Run>) = {}) {
  test(name, async () => {
    const run = await (typeof start === "function" ? start() : signedIn(start));
    let failure: { error: unknown } | null = null;
    try {
      await body(run);
    } catch (error) {
      failure = { error };
    }
    try {
      await run.finish(failure ? CLEANUP_MS : WAIT_MS);
    } catch (error) {
      failure ??= { error };
    }
    if (failure) throw failure.error;
  });
}

/** Presses the switch and waits until native holds the `connect` it asked for. */
async function pressConnect({ app, native, go, wait }: Run) {
  native.hold("connect");
  go("press the switch", app.press("id:connect-toggle"));
  await wait("the connect request native holds", () => native.pending("connect").length === 1);
}

describe("answers that come late", () => {
  held("a poll left out when the app went to the background does not cover the one made on return", async (run) => {
    const { app, native, go, wait, step, reply } = run;
    native.hold("status");
    go("poll", tick(app));
    await wait("the poll native holds", () => native.pending("status").length === 1);
    expect(native.pending("status").length).toBe(1);
    await step("to the background", app.setLifecycle("background"));
    go("back to the front", app.setLifecycle("active"));
    await wait("the poll made on return", () => native.pending("status").length === 2);
    expect(native.pending("status").length).toBe(2);
    const [old, fresh] = native.pending("status");
    reply(fresh, { state: "connected", connectedAt: Date.now(), uploaded: 10, downloaded: 20 });
    await wait("the fresh answer on screen", () => app.texts().includes("已连接"));
    reply(old, { state: "disconnected", connectedAt: null, uploaded: 0, downloaded: 0 });
    // Every request is answered now, so that the steps end only when the app is quiet again: it has seen the old answer.
    await run.finish();
    expect(app.texts()).toContain("已连接");
  });

  held("an answer to a user action that is older than a poll shown meanwhile leaves the state, and the state is read again", async (run) => {
    const { app, native, go, wait, reply } = run;
    await pressConnect(run);
    native.wire.state = "connected";
    native.wire.connectedAt = Date.now();
    go("poll", tick(app));
    await wait("the poll on screen", () => app.texts().includes("已连接"));
    const polls = native.count("status");
    // The read that follows the old answer is held, to see what the old answer alone left on screen.
    native.hold("status");
    reply(native.pending("connect")[0], { state: "connecting", connectedAt: null });
    await wait("the state read again", () => native.pending("status").length === 1);
    expect(native.count("status")).toBeGreaterThan(polls);
    expect(app.texts()).toContain("已连接");
    expect(app.texts()).not.toContain("正在连接…");
  });

  held("an old answer to an action still shows its error, on the state that is shown", async (run) => {
    const { app, native, go, wait, reply } = run;
    await pressConnect(run);
    native.wire.state = "connected";
    native.wire.connectedAt = Date.now();
    go("poll", tick(app));
    await wait("the poll on screen", () => app.texts().includes("已连接"));
    native.hold("status");
    reply(native.pending("connect")[0], { state: "connecting", connectedAt: null, error: "无法启动隧道", errorKind: "engine" });
    await wait("the state read again", () => native.pending("status").length === 1);
    expect(app.texts()).toContain("已连接");
    await run.finish();
    // The tunnel is up, so the banner (shown for a tunnel that failed) does not appear; the error is held on the state.
    expect(app.texts()).toContain("已连接");
  });

  held("an answer from before the session changed does not bring the old session back", async (run) => {
    const { app, native, go, wait, reply } = run;
    await pressConnect(run);
    // Elsewhere the session was revoked: epoch 4, nobody signed in. No ids here: the epoch alone tells.
    native.wire.account = null;
    native.wire.sessionEpoch = 4;
    go("poll", tick(app));
    await wait("the login page", () => app.shows("id:mobile-login"));
    expect(app.shows("id:mobile-login")).toBe(true);
    native.hold("status");
    reply(native.pending("connect")[0], { requestId: 0, sessionEpoch: 3, account: ME, state: "connected", connectedAt: Date.now() });
    await wait("the state read again", () => native.pending("status").length === 1);
    expect(app.shows("id:mobile-login")).toBe(true);
    expect(app.shows("id:connect-toggle")).toBe(false);
  });

  test("a newer session is taken at once, and what was said about the old account is not kept for the new one", async () => {
    const { app, native, wait } = await signedIn();
    native.wire.error = "同步失败";
    await app.clock!.runFor(2000);
    await wait("the error banner", () => app.shows("id:overview-error"));
    native.wire.error = null;
    await app.clock!.runFor(2000);
    // The tunnel is down and native has stopped saying it: the message is still being kept readable.
    expect(app.shows("id:overview-error")).toBe(true);
    native.wire.account = "other@example.com";
    native.wire.sessionEpoch = 4;
    await app.clock!.runFor(2000);
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.shows("id:connect-toggle")).toBe(true);
  });
});

describe("answers of a session that is gone", () => {
  held("an action's error from the old account is not shown on the new one, and the state is read again", async (run) => {
    const { app, native, wait, step, reply } = run;
    await pressConnect(run);
    // Meanwhile another account signed in on this device (epoch 4).
    native.wire.account = "other@example.com";
    native.wire.sessionEpoch = 4;
    await step("poll", tick(app));
    const polls = native.count("status");
    native.hold("status");
    reply(native.pending("connect")[0], { requestId: 1, sessionEpoch: 3, account: ME, state: "disconnected", error: "旧账号的错误", errorKind: "network" });
    await wait("the state read again", () => native.pending("status").length === 1);
    expect(native.count("status")).toBeGreaterThan(polls);
    expect(app.texts()).not.toContain("旧账号的错误");
    await run.finish();
    expect(app.texts()).not.toContain("旧账号的错误");
  });

  held("an old action's bridge failure after the session changed is not shown either", async (run) => {
    const { app, native, wait, step, refuse } = run;
    await pressConnect(run);
    native.wire.account = "other@example.com";
    native.wire.sessionEpoch = 4;
    await step("poll", tick(app));
    native.hold("status");
    refuse(native.pending("connect")[0], "旧账号的错误");
    await wait("the state read again", () => native.pending("status").length === 1);
    expect(app.texts()).not.toContain("旧账号的错误");
    expect(app.shows("id:overview-error")).toBe(false);
  });

  held("an old worker failure without an epoch stays out of the new session", async (run) => {
    const { app, native, go, wait, step, reply } = run;
    await pressConnect(run);
    native.wire.sessionEpoch = 4;
    await step("poll", tick(app));
    // A poll already in flight at the end of the action will be discarded. Reconciliation needs a fresh one.
    native.hold("status");
    go("second poll", tick(app));
    await wait("the poll in flight", () => native.pending("status").length === 1);
    expect(native.pending("status").length).toBe(1);
    const polls = native.count("status");
    reply(native.pending("connect")[0], { sessionEpoch: 0, account: null, state: "error", errorKind: "internal", error: "旧任务失败" });
    await wait("the state read again", () => native.pending("status").length === 2);
    expect(native.count("status")).toBeGreaterThan(polls);
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.shows("id:connect-toggle")).toBe(true);
    // The fresh read is answered first; the poll that was in flight answers last, and is not used.
    const [inFlight, fresh] = native.pending("status");
    reply(fresh);
    reply(inFlight);
    await run.finish();
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.shows("id:connect-toggle")).toBe(true);
  });

  test("signing in again as the same account clears what was said and the traffic of the session before", async () => {
    const { app, native, wait } = await signedIn();
    native.wire.error = "同步失败";
    await app.clock!.runFor(2000);
    await wait("the error banner", () => app.shows("id:overview-error"));
    native.wire.error = null;
    await app.clock!.runFor(2000);
    expect(app.shows("id:overview-error")).toBe(true);
    // Same account, same service, a new session.
    native.wire.sessionEpoch = 4;
    await app.clock!.runFor(2000);
    expect(app.shows("id:overview-error")).toBe(false);
  });

  test("another public key on the same address clears the error held for the old one", async () => {
    const { app, native, wait } = await signedIn();
    native.wire.error = "同步失败";
    await app.clock!.runFor(2000);
    await wait("the error banner", () => app.shows("id:overview-error"));
    native.wire.error = null;
    native.wire.serverKey = OTHER_KEY;
    await app.clock!.runFor(2000);
    expect(app.shows("id:overview-error")).toBe(false);
  });
});

describe("the window while connecting", () => {
  held("Android VPN revocation is visible on the first poll while connecting", async (run) => {
    const { app, native, step } = run;
    await pressConnect(run);
    const error = "VPN 连接已被系统撤销。";
    native.nextStatus({ state: "disconnected", error, errorKind: "engine" });
    await step("poll", tick(app));
    expect(app.texts()).toContain(error);
    expect(app.texts()).not.toContain("正在连接…");
    expect(app.shows("id:connect-toggle")).toBe(true);
  }, () => signedIn({}, "android"));

  held("a poll that says disconnected while connect runs still reads as connecting", async (run) => {
    const { app, native, step } = run;
    await pressConnect(run);
    const polls = native.count("status");
    await step("poll", tick(app));
    expect(native.count("status")).toBeGreaterThan(polls);
    expect(app.texts()).toContain("正在连接…");
  });

  held("a session revoked while connecting is shown at once, not hidden behind connecting", async (run) => {
    const { app, native, go, wait } = run;
    await pressConnect(run);
    native.wire.account = null;
    native.wire.sessionEpoch = 4;
    native.wire.state = "disconnected";
    go("poll", tick(app));
    await wait("the login page", () => app.shows("id:mobile-login"));
    expect(app.shows("id:mobile-login")).toBe(true);
    await run.finish();
    expect(app.shows("id:mobile-login")).toBe(true);
  });

  held("a permanent failure of the same session is shown while connecting", async (run) => {
    const { app, native, go, wait } = run;
    await pressConnect(run);
    native.nextStatus({ state: "error", error: "凭据已过期", errorKind: "expired" });
    go("poll", tick(app));
    await wait("the failure on screen", () => app.texts().includes("凭据已过期"));
    expect(app.texts()).toContain("凭据已过期");
    expect(app.texts()).not.toContain("正在连接…");
  });

  test("connecting does not stick when native keeps failing after the action ended", async () => {
    const { app, native } = await signedIn();
    native.wire.state = "connecting";
    await app.clock!.runFor(2000);
    expect(app.texts()).toContain("正在连接…");
    native.wire.state = "error";
    native.wire.error = "无法启动隧道";
    native.wire.errorKind = "engine";
    await app.clock!.runFor(30_000);
    expect(app.texts()).toContain("无法启动隧道");
    expect(app.texts()).not.toContain("正在连接…");
  });
});

describe("what native says that is not an alarm", () => {
  test("a poll native calls stale is not shown, the next one is", async () => {
    const { app, wait } = await launch({}, (native) => native.nextStatus({ account: null, error: "会话已变更", errorKind: "staleSession" }));
    await wait("the loading page", () => app.shows("id:loading"));
    expect(app.texts()).not.toContain("会话已变更");
    await app.clock!.runFor(2000);
    await wait("the connect switch", () => app.shows("id:connect-toggle"));
    expect(app.texts()).not.toContain("会话已变更");
  });

  test("a cancelled connect left in the first answer is no error", async () => {
    const { app, wait } = await launch({}, (native) => native.nextStatus({ state: "disconnected", error: "连接已取消", errorKind: "cancelled" }));
    await wait("the connect switch", () => app.shows("id:connect-toggle"));
    expect(app.shows("id:overview-error")).toBe(false);
    expect(app.texts()).not.toContain("连接已取消");
  });

  test("a failure that names no session shows its error and does not sign the user out", async () => {
    const { app, native, wait } = await signedIn();
    native.nextStatus({ account: null, configured: true, state: "disconnected", error: "后台任务意外终止", errorKind: "internal", sessionEpoch: 0 });
    await app.clock!.runFor(2000);
    await wait("the error banner", () => app.shows("id:overview-error"));
    expect(app.texts()).toContain("后台任务意外终止");
    expect(app.shows("id:connect-toggle")).toBe(true);
    expect(app.shows("id:mobile-login")).toBe(false);
  });

  held("declining VPN permission preserves the account and allows an immediate retry", async (run) => {
    const { app, native, wait, reply } = run;
    await pressConnect(run);
    const error = "未授予 VPN 权限，连接已取消。";
    reply(native.pending("connect")[0], { account: null, sessionEpoch: 0, state: "disconnected", errorKind: "cancelled", error });
    await wait("permission message", () => app.texts().includes(error) && app.texts().includes("未连接"));
    expect(app.shows("id:mobile-login")).toBe(false);
    native.release("connect");
    await app.press("id:overview-error-dismiss");
    await app.press("id:connect-toggle");
    await wait("connected", () => app.texts().includes("已连接"));
    expect(app.texts()).not.toContain(error);
  });

  test("a cold IPC failure waits for session state before choosing a page", async () => {
    const error = "后台任务意外终止";
    const { app, wait } = await launch({}, (native) =>
      native.nextStatus({ account: null, sessionEpoch: 0, state: "error", errorKind: "internal", error }));
    await wait("startup failure", () => app.texts().includes(error));
    expect(app.shows("id:loading")).toBe(true);
    expect(app.shows("id:mobile-login")).toBe(false);
    await tick(app);
    await wait("recovered session", () => app.shows("id:connect-toggle"));
    expect(app.texts()).not.toContain(error);
  });

  test("a sessionless error without text cannot sign out, but an authenticated revocation can", async () => {
    const { app, native, wait } = await signedIn();
    native.nextStatus({ account: null, sessionEpoch: 0, errorKind: "internal", error: null });
    await tick(app);
    await wait("bridge error", () => app.shows("id:overview-error"));
    expect(app.shows("id:connect-toggle")).toBe(true);
    native.nextStatus({ account: null, sessionEpoch: 4, errorKind: "revoked", error: "会话已撤销" });
    await tick(app);
    await wait("signed out", () => app.shows("id:mobile-login"));
    expect(app.shows("id:connect-toggle")).toBe(false);
  });

  test("a native without ids or epochs works as before", async () => {
    const { app, native, wait } = await signedIn({ sessionEpoch: 0 });
    await app.press("id:connect-toggle");
    await wait("connected on screen", () => app.texts().includes("已连接"));
    native.wire.state = "disconnected";
    native.wire.connectedAt = null;
    await app.clock!.runFor(2000);
    await wait("disconnected on screen", () => app.texts().includes("未连接"));
  });
});

describe("the background", () => {
  test("no request and no timer run in the background; returning asks at once", async () => {
    const { app, native } = await signedIn();
    await app.setLifecycle("background");
    const before = native.count("status");
    await app.clock!.runFor(20_000);
    expect(native.count("status")).toBe(before);
    await app.setLifecycle("active");
    expect(native.count("status")).toBe(before + 1);
  });
});

describe("incremental lists", () => {
  const at = Date.now() - 5000;
  const row = (id: string) => ({ id, startedAt: at, endedAt: at + 1000, domain: "example.org", rule: "MATCH", policy: "Proxy", outbound: "node-a", uploaded: 10, downloaded: 2048, count: 1 });
  const hours = [{ at: Math.floor(at / 3_600_000) * 3_600_000, uploaded: 1, downloaded: 2 }];
  const full = (baseline: number, rows: string[] = ["r1"]) => ({ hours, flows: rows.map(row), baseline });
  /** What a poll that brings nothing new looks like: the lists are left out, as equal to those of `reuse`. */
  const quiet = (reuse: number, baseline = reuse) => ({ hours: undefined, flows: undefined, baseline, reuse });
  const asked = (native: ReturnType<typeof stamped>) => native.log.filter((r) => r.action === "status").map((r) => r.baseline);

  async function connected(first: Patch = full(11), initial: Patch = {}) {
    const run = await launch({ state: "connected", connectedAt: at, ...initial }, (native) => native.nextStatus(first));
    await run.wait("the connect switch", () => run.app.shows("id:connect-toggle"));
    await run.app.keyboard.press("mod+2");
    await run.wait("the list of connections", () => run.app.shows("id:flow-connections"));
    return run;
  }
  const poll = async (app: App, native: Native, patch: Patch) => {
    native.nextStatus(patch);
    await app.clock!.runFor(2000);
  };

  test("the first poll asks for everything; the baseline native names is the one sent next, until it changes", async () => {
    const { app, native } = await connected();
    await poll(app, native, quiet(11));
    await poll(app, native, quiet(11));
    expect(app.shows("id:flow-connections")).toBe(true);
    await poll(app, native, { ...quiet(11, 12), flows: [row("r1"), row("r2")] });
    await poll(app, native, quiet(12));
    expect(asked(native)).toEqual([undefined, 11, 11, 11, 12]);
    expect(app.shows("id:flow-connections")).toBe(true);
  });

  test("a list that really is empty now is shown as empty, not as left out", async () => {
    const { app, native } = await connected();
    await poll(app, native, { ...quiet(11, 12), flows: [] });
    expect(app.shows("id:flow-connections")).toBe(false);
    await poll(app, native, quiet(12));
    expect(app.shows("id:flow-connections")).toBe(false);
    expect(asked(native)).toEqual([undefined, 11, 12]);
  });

  test("lists left out for a baseline that is not the held one are not shown, and the next poll asks for everything", async () => {
    const { app, native } = await connected();
    await poll(app, native, { ...quiet(99), state: "disconnected", connectedAt: null });
    // Not taken: the lists held stay, they are not replaced by lists the reply could not have.
    expect(app.shows("id:flow-connections")).toBe(true);
    await poll(app, native, full(21, ["r1", "r2"]));
    expect(asked(native)).toEqual([undefined, 11, undefined]);
    await poll(app, native, quiet(21));
    expect(asked(native)).toEqual([undefined, 11, undefined, 21]);
    expect(app.shows("id:flow-connections")).toBe(true);
  });

  test("lists left out for another sign-in, or by a native that names none, are not believed", async () => {
    const { app, native } = await connected();
    await poll(app, native, { ...quiet(11), sessionEpoch: 4 });
    await app.clock!.runFor(2000);
    expect(asked(native)).toEqual([undefined, 11, undefined]);
    // No epoch: the lists may be kept for identity, but nothing is named to ask with again.
    const second = await connected(full(21, ["r1", "r2"]), { sessionEpoch: 0 });
    await second.app.clock!.runFor(2000);
    await second.app.clock!.runFor(2000);
    expect(asked(second.native)).toEqual([undefined, undefined, undefined]);
  });

  test("an action's answer carries whole lists and no baseline, so the next poll asks for everything", async () => {
    const { app, native } = await connected();
    await poll(app, native, quiet(11));
    await app.keyboard.press("mod+1");
    await app.press("id:connect-toggle");
    await poll(app, native, full(31));
    expect(asked(native)).toEqual([undefined, 11, undefined]);
    await poll(app, native, quiet(31));
    expect(asked(native)).toEqual([undefined, 11, undefined, 31]);
  });

  held(
    "an older poll answered after a newer one shows nothing and holds nothing",
    async (run) => {
      const { app, native, go, wait, step, reply } = run;
      native.hold("status");
      go("poll", tick(app));
      await wait("the poll native holds", () => native.pending("status").length === 1);
      await step("to the background", app.setLifecycle("background"));
      go("back to the front", app.setLifecycle("active"));
      await wait("the poll made on return", () => native.pending("status").length === 2);
      const [old, fresh] = native.pending("status");
      expect(asked(native).slice(-2)).toEqual([11, 11]);
      reply(fresh, { ...quiet(11, 12), flows: [row("r1"), row("r2")] });
      reply(old, quiet(11));
      // Every request is answered now, so that the steps end only when the app is quiet again: it has seen both answers.
      await run.finish();
      await step("poll", tick(app));
      // What the old answer said changed nothing: the baseline held is the newer one.
      expect(asked(native).slice(-1)).toEqual([12]);
    },
    () => connected(),
  );
});
