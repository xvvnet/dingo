import { X } from "lucide-solid";
import { Show, onCleanup, onMount, type JSX } from "solid-js";
import { Portal } from "solid-js/web";
import { useEnv } from "./env";

const FOCUSABLE = "button,input,select,textarea,a[href],[tabindex]";

/* 对话框:Esc 关闭、点击遮罩关闭、Tab 焦点循环;关闭后焦点回到打开前的元素。
 * 渲染到 body 下并带上 .cfg 作用域,避免被路由容器的 overflow / transform 裁剪。 */
export function Modal(props: {
  title: string;
  onClose: () => void;
  actions?: JSX.Element;
  size?: "sm" | "lg";
  children: JSX.Element;
  initialFocus?: () => HTMLElement | undefined;
}): JSX.Element {
  const { t } = useEnv();
  let dialog: HTMLDivElement | undefined;
  let closeBtn: HTMLButtonElement | undefined;
  const previous = document.activeElement as HTMLElement | null;
  const titleId = `cfg-dlg-${Math.random().toString(36).slice(2, 8)}`;

  onMount(() => (props.initialFocus?.() ?? closeBtn)?.focus());
  /* 关闭后把焦点还给打开前的元素。放到微任务里:此时主体的 inert 已经解除,焦点才能落回去 */
  onCleanup(() => {
    queueMicrotask(() => {
      if (previous && previous.isConnected) previous.focus();
    });
  });

  const onKeyDown = (e: KeyboardEvent): void => {
    if (e.key === "Escape") {
      e.stopPropagation();
      props.onClose();
      return;
    }
    if (e.key !== "Tab" || !dialog) return;
    const items = [...dialog.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
      (x) => !(x as HTMLButtonElement).disabled && x.tabIndex >= 0 && !x.hidden && x.getClientRects().length > 0,
    );
    const first = items[0];
    const last = items[items.length - 1];
    if (!first || !last) return;
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  };

  return (
    <Portal>
      <div class="cfg cfg-portal">
        <div
          class="cfg-ov"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) props.onClose();
          }}
          onKeyDown={onKeyDown}
        >
          <div ref={dialog} class={`cfg-dlg${props.size === "sm" ? " sm" : ""}`} role="dialog" aria-modal="true" aria-labelledby={titleId}>
            <div class="cfg-dh">
              <h2 id={titleId}>{props.title}</h2>
              {props.actions}
              <button ref={closeBtn} type="button" class="cfg-ib" title={t("act.close")} aria-label={t("act.close")} onClick={() => props.onClose()}>
                <X size={15} />
              </button>
            </div>
            <div class="cfg-db">{props.children}</div>
          </div>
        </div>
      </div>
    </Portal>
  );
}

/* 确认对话框(替代宿主的 confirm):文案里的换行按原样显示 */
export function ConfirmDialog(): JSX.Element {
  const { t, confirm } = useEnv();
  let okBtn: HTMLButtonElement | undefined;
  return (
    <Show when={confirm.request()}>
      {(req) => (
        <Modal title={t("title")} size="sm" onClose={() => confirm.settle(false)} initialFocus={() => okBtn}>
          <p class="cfg-confirm">{req().message}</p>
          <div class="cfg-foot">
            <span class="sp" />
            <button type="button" class="cfg-btn" onClick={() => confirm.settle(false)}>
              {t("act.cancel")}
            </button>
            <button ref={okBtn} type="button" class="primary cfg-btn" onClick={() => confirm.settle(true)}>
              {t("act.ok")}
            </button>
          </div>
        </Modal>
      )}
    </Show>
  );
}
