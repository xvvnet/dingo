import { For, Show, createEffect, createSignal, onCleanup, type Accessor } from "solid-js";
import type { Language } from "../../shared";
import { spanLabel } from "../format";
import { t, type MsgKey } from "../i18n";
import { PRESETS, localInput, plainWindow, validateCustomRange } from "../timeRange";
import type { TimeRange } from "../types";

export interface RangeControlProps {
  range: Accessor<TimeRange>;
  lang: Accessor<Language>;
  active: Accessor<boolean>;
  onChange: (next: TimeRange) => void;
}

export function RangeControl(props: RangeControlProps) {
  const [open, setOpen] = createSignal(false);
  const [fromVal, setFromVal] = createSignal("");
  const [toVal, setToVal] = createSignal("");
  const [errorKey, setErrorKey] = createSignal<MsgKey | null>(null);

  let wrapEl: HTMLDivElement | undefined;
  let customBtnEl: HTMLButtonElement | undefined;
  let fromInputEl: HTMLInputElement | undefined;
  let armTimer: ReturnType<typeof setTimeout> | undefined;

  const closePop = () => {
    if (armTimer !== undefined) {
      clearTimeout(armTimer);
      armTimer = undefined;
    }
    setOpen(false);
    setErrorKey(null);
  };

  const openPop = () => {
    const w = plainWindow(props.range());
    setFromVal(localInput(w.from));
    setToVal(localInput(Math.min(w.to, Date.now())));
    setErrorKey(null);
    setOpen(true);
    queueMicrotask(() => fromInputEl?.focus());
  };

  // Close popover whenever the parent view becomes hidden.
  createEffect(() => {
    if (!props.active() && open()) {
      closePop();
    }
  });

  createEffect(() => {
    if (!open()) return;
    const onDocPointerDown = (e: PointerEvent) => {
      if (wrapEl && e.target instanceof Node && !wrapEl.contains(e.target)) {
        closePop();
      }
    };
    const onWrapKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        closePop();
        customBtnEl?.focus();
      }
    };
    const el = wrapEl;
    armTimer = setTimeout(() => {
      armTimer = undefined;
      document.addEventListener("pointerdown", onDocPointerDown);
    }, 0);
    el?.addEventListener("keydown", onWrapKeyDown);
    onCleanup(() => {
      if (armTimer !== undefined) {
        clearTimeout(armTimer);
        armTimer = undefined;
      }
      document.removeEventListener("pointerdown", onDocPointerDown);
      el?.removeEventListener("keydown", onWrapKeyDown);
    });
  });

  const isCustom = () => !props.range().preset;
  const customLabel = () => {
    const r = props.range();
    return r.preset ? t(props.lang(), "rg.custom") : spanLabel(r.from, r.to, props.lang());
  };

  const submitCustom = (e: SubmitEvent) => {
    e.preventDefault();
    const res = validateCustomRange(fromVal(), toVal());
    if (!res.ok) {
      setErrorKey(res.errorKey);
      return;
    }
    closePop();
    props.onChange({ from: res.from, to: res.to });
  };

  return (
    <div class="tr-range" ref={wrapEl}>
      <div class="tr-seg" role="radiogroup" aria-label={t(props.lang(), "rg.label")}>
        <For each={PRESETS}>
          {(p) => (
            <button
              type="button"
              role="radio"
              aria-checked={props.range().preset === p.k}
              onClick={() => {
                closePop();
                props.onChange({ preset: p.k });
              }}
            >
              {t(props.lang(), `rg.${p.k}` as MsgKey)}
            </button>
          )}
        </For>
        <button
          ref={customBtnEl}
          type="button"
          role="radio"
          aria-checked={isCustom()}
          title={customLabel()}
          aria-haspopup="dialog"
          aria-expanded={open()}
          onClick={() => (open() ? closePop() : openPop())}
        >
          <span>{customLabel()}</span>
        </button>
      </div>

      <Show when={open()}>
        <form
          class="tr-pop"
          role="dialog"
          aria-label={t(props.lang(), "rg.customAria")}
          novalidate
          onSubmit={submitCustom}
        >
          <label>
            <span>{t(props.lang(), "rg.from")}</span>
            <input
              ref={fromInputEl}
              class="tr-field"
              type="datetime-local"
              value={fromVal()}
              required
              onInput={(e) => setFromVal(e.currentTarget.value)}
            />
          </label>
          <label>
            <span>{t(props.lang(), "rg.to")}</span>
            <input
              class="tr-field"
              type="datetime-local"
              value={toVal()}
              required
              onInput={(e) => setToVal(e.currentTarget.value)}
            />
          </label>
          <Show when={errorKey()}>
            {(key) => (
              <div class="tr-pop-err error" role="alert">
                {t(props.lang(), key())}
              </div>
            )}
          </Show>
          <div class="tr-pop-row">
            <button type="button" class="tr-btn" onClick={closePop}>
              {t(props.lang(), "cancel")}
            </button>
            <button type="submit" class="tr-btn primary">
              {t(props.lang(), "rg.apply")}
            </button>
          </div>
        </form>
      </Show>
    </div>
  );
}
