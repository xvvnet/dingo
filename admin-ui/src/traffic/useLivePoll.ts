import { createEffect, createMemo, createSignal, on, onCleanup, onMount, type Accessor } from "solid-js";
import type { PageProps } from "../shared";
import { errMessage, isAbortError, qs } from "./format";
import { t } from "./i18n";
import { readLive, type LiveDevice, type LiveResponse } from "./types";

const POLL_MS = 2500;
const TIMEOUT_MS = 8000;

/** Polls `/live` while `enabled` and the document is visible, backing off after failures. */
export function useLivePoll(
  props: Pick<PageProps, "api" | "lang">,
  enabled: Accessor<boolean>,
  onData: (devices: LiveDevice[]) => void,
) {
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [updatedAt, setUpdatedAt] = createSignal(0);
  const running = createMemo(enabled);

  let seq = 0;
  let fails = 0;
  let ctrl: AbortController | null = null;
  let pollTimer: ReturnType<typeof setTimeout> | undefined;
  let timeoutTimer: ReturnType<typeof setTimeout> | undefined;

  const canRun = () => running() && !document.hidden;

  const clearTimers = () => {
    clearTimeout(pollTimer);
    clearTimeout(timeoutTimer);
    pollTimer = timeoutTimer = undefined;
  };

  const stop = () => {
    clearTimers();
    seq += 1;
    ctrl?.abort();
    ctrl = null;
    setBusy(false);
  };

  const scheduleNext = (ms: number) => {
    clearTimeout(pollTimer);
    pollTimer = canRun() ? setTimeout(poll, ms) : undefined;
  };

  const poll = () => {
    clearTimeout(pollTimer);
    pollTimer = undefined;
    if (!canRun()) return;
    ctrl?.abort();
    clearTimeout(timeoutTimer);

    const my = ++seq;
    const ac = new AbortController();
    ctrl = ac;
    let timedOut = false;
    timeoutTimer = setTimeout(() => {
      if (my === seq) {
        timedOut = true;
        ac.abort();
      }
    }, TIMEOUT_MS);
    setBusy(updatedAt() === 0);

    const settle = () => {
      clearTimeout(timeoutTimer);
      timeoutTimer = undefined;
      ctrl = null;
      setBusy(false);
    };

    props.api.get<LiveResponse>(`/live${qs({ watch: 1 })}`, ac.signal).then(
      (res) => {
        if (my !== seq) return;
        settle();
        fails = 0;
        setUpdatedAt(Date.now());
        setError(null);
        onData(readLive(res));
        scheduleNext(POLL_MS);
      },
      (e: unknown) => {
        if (my !== seq || (!timedOut && isAbortError(e))) return;
        settle();
        fails += 1;
        setError(timedOut ? t(props.lang(), "err.net") : errMessage(e, props.lang()));
        scheduleNext(Math.min(POLL_MS * Math.pow(2, fails), 15_000));
      },
    );
  };

  // A successful response schedules the next tick, never an immediate fetch.
  const sync = () => {
    if (canRun()) poll();
    else stop();
  };
  createEffect(on(running, sync));

  onMount(() => {
    document.addEventListener("visibilitychange", sync);
    onCleanup(() => {
      document.removeEventListener("visibilitychange", sync);
      stop();
    });
  });

  return { busy, error, updatedAt, retry: poll };
}
