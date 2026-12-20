import { For, createSignal, onCleanup } from "solid-js";
import { CircleAlert, CircleCheck, X } from "lucide-solid";
import type { Translator } from "../i18n";

export interface Toast {
  id: number;
  message: string;
  kind: "success" | "error";
}

const LIFETIME = { success: 3500, error: 6500 } as const;
const LIMIT = 4;

export function createToasts() {
  const [items, setItems] = createSignal<Toast[]>([]);
  const timers = new Map<number, ReturnType<typeof setTimeout>>();
  let next = 0;

  const dismiss = (id: number) => {
    clearTimeout(timers.get(id));
    timers.delete(id);
    setItems((list) => list.filter((toast) => toast.id !== id));
  };
  const arm = (toast: Toast) => {
    clearTimeout(timers.get(toast.id));
    timers.set(toast.id, setTimeout(() => dismiss(toast.id), LIFETIME[toast.kind]));
  };
  const hold = (id: number) => {
    clearTimeout(timers.get(id));
    timers.delete(id);
  };
  const release = (id: number) => {
    const toast = items().find((entry) => entry.id === id);
    if (toast) arm(toast);
  };
  const clear = () => {
    timers.forEach(clearTimeout);
    timers.clear();
    setItems([]);
  };
  const notify = (message: string, kind: "success" | "error" = "success") => {
    if (!message) return;
    const same = items().find((toast) => toast.message === message && toast.kind === kind);
    if (same) {
      arm(same);
      return;
    }
    const toast: Toast = { id: ++next, message, kind };
    setItems((list) => [...list, toast].slice(-LIMIT));
    arm(toast);
    // Anything pushed out of the stack must not keep a timer alive.
    for (const id of [...timers.keys()]) if (!items().some((entry) => entry.id === id)) hold(id);
  };

  onCleanup(clear);
  return { items, notify, dismiss, hold, release, clear };
}

export type Toasts = ReturnType<typeof createToasts>;

export function ToastRegion(props: { toasts: Toasts; t: Translator }) {
  return (
    <div class="toasts" role="region" aria-label={props.t("notifications")}>
      <For each={props.toasts.items()}>
        {(toast) => (
          <div
            class="toast"
            classList={{ error: toast.kind === "error" }}
            role={toast.kind === "error" ? "alert" : "status"}
            onPointerEnter={() => props.toasts.hold(toast.id)}
            onPointerLeave={() => props.toasts.release(toast.id)}
            onFocusIn={() => props.toasts.hold(toast.id)}
            onFocusOut={() => props.toasts.release(toast.id)}
          >
            {toast.kind === "error" ? <CircleAlert size={15} aria-hidden="true" /> : <CircleCheck size={15} aria-hidden="true" />}
            <span>{toast.message}</span>
            <button type="button" class="icon-button toast-close" aria-label={props.t("dismiss")} onClick={() => props.toasts.dismiss(toast.id)}>
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        )}
      </For>
    </div>
  );
}
