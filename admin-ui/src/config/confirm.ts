import { createSignal, onCleanup } from "solid-js";

/* Promise 风格的确认对话框状态:ask() 返回用户的选择;卸载时未决的请求按「取消」处理。 */
export interface ConfirmRequest {
  message: string;
  resolve: (ok: boolean) => void;
}

export function createConfirm() {
  const [request, setRequest] = createSignal<ConfirmRequest | null>(null);

  const settle = (ok: boolean): void => {
    const r = request();
    if (!r) return;
    setRequest(null);
    r.resolve(ok);
  };

  const ask = (message: string): Promise<boolean> =>
    new Promise<boolean>((resolve) => {
      request()?.resolve(false);
      setRequest({ message, resolve });
    });

  onCleanup(() => {
    request()?.resolve(false);
  });

  return { request, ask, settle };
}

export type Confirmer = ReturnType<typeof createConfirm>;
