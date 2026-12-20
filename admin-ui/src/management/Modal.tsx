import { Show, createUniqueId, onCleanup, onMount, type JSX } from "solid-js";
import type { I18n } from "./i18n";

type T = I18n["t"];

/** A modal on the native <dialog>: focus is trapped, Esc and the backdrop close it (unless busy), focus returns on close. */
export function Modal(props: { title: string; onClose: () => void; busy?: boolean; children: JSX.Element }) {
  const titleId = createUniqueId();
  const opener = document.activeElement as HTMLElement | null;
  let dialog!: HTMLDialogElement;
  onMount(() => {
    dialog.showModal();
    const first = dialog.querySelector<HTMLElement>("[data-initial]") ?? dialog.querySelector<HTMLElement>("input,select,textarea,button");
    first?.focus();
  });
  onCleanup(() => {
    if (dialog.open) dialog.close();
    if (opener?.isConnected) opener.focus();
  });
  const dismiss = () => { if (!props.busy) props.onClose(); };
  return (
    <dialog
      ref={dialog}
      class="mg-dialog"
      aria-labelledby={titleId}
      onCancel={(e) => { e.preventDefault(); dismiss(); }}
      onClick={(e) => { if (e.target === dialog) dismiss(); }}
    >
      <div class="mg-dialog-body">
        <h2 id={titleId}>{props.title}</h2>
        {props.children}
      </div>
    </dialog>
  );
}

export function ConfirmModal(props: {
  t: T;
  title: string;
  message: string;
  okLabel: string;
  danger?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <Modal title={props.title} onClose={props.onClose}>
      <form method="dialog" onSubmit={(e) => { e.preventDefault(); props.onConfirm(); }}>
        <p class="mg-dialog-text">{props.message}</p>
        <div class="mg-dialog-actions">
          <button type="button" class="mg-btn" data-initial={props.danger ? "" : undefined} onClick={props.onClose}>{props.t("cancel")}</button>
          <button type="submit" classList={{ "mg-btn": true, danger: !!props.danger, solid: !!props.danger, primary: !props.danger }} data-initial={props.danger ? undefined : ""}>{props.okLabel}</button>
        </div>
      </form>
    </Modal>
  );
}

export function Spinner() {
  return <span class="mg-spin" aria-hidden="true" />;
}

export function ErrorLine(props: { id?: string; message: string }) {
  return (
    <div class="mg-err" id={props.id} role="alert">
      <Show when={props.message}>{props.message}</Show>
    </div>
  );
}
