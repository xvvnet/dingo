// What decides whether a reply from native may change what the client shows. Pure: no signals, no timers, no
// native module, so the rules are tested on their own (Replies.test.tsx) and `client.ts` only applies them.
//
// Native stamps every snapshot with `requestId` (positive, increasing in the order requests were made) and
// `sessionEpoch` (positive, increasing whenever the signed-in session changes: sign-in, sign-out, revocation), and
// names a failure's kind in `errorKind`. A build that predates them sends nothing, or 0: such a reply cannot be
// ordered by these and is taken as it comes (the client's own action generations still apply to it).

import type { NativeControlErrorKind } from "dingo-native";

/** The ordering fields of one reply. 0 means native did not say. */
export interface Stamp {
  requestId: number;
  sessionEpoch: number;
  errorKind: NativeControlErrorKind | null;
}

/** Every kind native names (the record makes the compiler say so when native adds one). */
const KINDS: Record<NativeControlErrorKind, true> = {
  invalidRequest: true,
  unconfigured: true,
  unauthorized: true,
  revoked: true,
  expired: true,
  staleSession: true,
  cancelled: true,
  network: true,
  server: true,
  engine: true,
  internal: true,
};

/** A kind that no retry will undo: the session or the setup is gone, not just this attempt. Never a transient to hide. */
export function isPermanent(kind: NativeControlErrorKind | null): boolean {
  return kind === "revoked" || kind === "expired" || kind === "unauthorized" || kind === "unconfigured" || kind === "invalidRequest";
}

/** Where a reply came from: a status poll, or the answer to a user action (whose error the user must still see). */
export type Origin = "poll" | "action";

/**
 * What a reply may do. `take`: replace the shown state. `keep`: leave the state, but its error is still shown (an
 * action's answer the user waits for, or a failure native could not tie to a session). `drop`: nothing; it is old.
 */
export type Verdict = "take" | "keep" | "drop";

export interface Gate {
  /** Judges a reply without recording it. `failed`: the reply carries an error. */
  check(stamp: Stamp, origin: Origin, failed: boolean): Verdict;
  /** The newest session epoch among the replies taken (0: none said). */
  session(): number;
  /** Records a taken reply. True when it opened a newer session than the one shown (not the first one seen). */
  commit(stamp: Stamp): boolean;
  /** Forgets what was seen. */
  reset(): void;
}

function whole(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : 0;
}

/** The ordering fields of a raw snapshot; anything unusable reads as "not said". */
export function stampOf(raw: { requestId?: unknown; sessionEpoch?: unknown; errorKind?: unknown }): Stamp {
  return {
    requestId: whole(raw.requestId),
    sessionEpoch: whole(raw.sessionEpoch),
    // A kind this client does not know (a newer native) reads as not said.
    errorKind: typeof raw.errorKind === "string" && Object.prototype.hasOwnProperty.call(KINDS, raw.errorKind) ? (raw.errorKind as NativeControlErrorKind) : null,
  };
}

export function createGate(): Gate {
  /** The newest request and session epoch among the replies taken. */
  let lastId = 0;
  let epoch = 0;
  return {
    check(stamp, origin, failed) {
      // A reply of a session that is gone says nothing about this one, not its state and not its error (which would
      // be shown against another account or service): dropped, whoever asked. The caller reads again.
      if (stamp.errorKind === "staleSession") return "drop";
      if (stamp.sessionEpoch > 0 && stamp.sessionEpoch < epoch) return "drop";
      // Older than a reply taken, in the same session: the state is not replaced, but what the user's action got
      // as an answer (its error above all) is still theirs to see.
      const old = origin === "poll" ? "drop" : "keep";
      // A failure that names no session (native's own "worker died" answer is one) says nothing about the state
      // of a session that is known: its error is shown, the state stays.
      // Even at startup a stamped IPC failure cannot establish a signed-out session.
      // Legacy snapshots without any ordering fields still carry their own state.
      if (failed && stamp.sessionEpoch === 0 && (epoch > 0 || stamp.requestId > 0 || stamp.errorKind !== null)) return "keep";
      // Requests are numbered as they are made, answers come in any order: an older one never covers a newer one.
      if (stamp.requestId > 0 && stamp.requestId < lastId) return old;
      return "take";
    },
    session() {
      return epoch;
    },
    commit(stamp) {
      const advanced = epoch > 0 && stamp.sessionEpoch > epoch;
      if (stamp.requestId > lastId) lastId = stamp.requestId;
      if (stamp.sessionEpoch > epoch) epoch = stamp.sessionEpoch;
      return advanced;
    },
    reset() {
      lastId = 0;
      epoch = 0;
    },
  };
}

/** Whether two flat records hold the same values (primitives only). */
export function shallowEqual<T extends object>(a: T, b: T): boolean {
  if (a === b) return true;
  const ka = Object.keys(a) as (keyof T)[];
  if (ka.length !== Object.keys(b).length) return false;
  for (const key of ka) {
    if (!Object.is(a[key], b[key])) return false;
  }
  return true;
}

/**
 * `next` with the items of `previous` it equals put back, and `previous` itself when nothing changed: a list that
 * did not change keeps its identity, so what reads it is not told it did. Items are matched by position.
 */
export function reuse<T>(next: T[], previous: readonly T[] | null, same: (a: T, b: T) => boolean): T[] {
  if (previous === null) return next;
  const common = Math.min(previous.length, next.length);
  let all = previous.length === next.length;
  for (let i = 0; i < common; i += 1) {
    if (same(previous[i], next[i])) next[i] = previous[i];
    else all = false;
  }
  return all ? (previous as T[]) : next;
}

/** Whether two lists hold equal items in the same order. */
export function sameList<T>(a: readonly T[], b: readonly T[], same: (x: T, y: T) => boolean): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i] && !same(a[i], b[i])) return false;
  }
  return true;
}
