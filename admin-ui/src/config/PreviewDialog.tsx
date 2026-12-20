import { Copy } from "lucide-solid";
import { Match, Show, Switch, type JSX } from "solid-js";
import { useEnv } from "./env";
import { Modal } from "./Modal";
import { Loading } from "./ui";

/* YAML 预览:默认隐藏密码;勾选「显示密码」才请求带真实密码的版本。复制的永远是当前显示的内容。 */
export function PreviewDialog(): JSX.Element {
  const { t, ed, prev } = useEnv();
  const title = (): string => (prev.source() === "saved" ? t("pv.titleSaved", { v: ed.version() }) : t("pv.title"));
  return (
    <Show when={prev.source()}>
      <Modal
        title={title()}
        onClose={() => prev.close()}
        actions={
          <>
            <Show when={prev.hasSecret() && prev.masked().st === "ready"}>
              <label class="cfg-nr cfg-reveal">
                <input type="checkbox" checked={prev.reveal()} onChange={(e) => prev.toggleReveal(e.currentTarget.checked)} />
                {t("pv.reveal")}
              </label>
            </Show>
            <button type="button" class="cfg-btn sm" disabled={!prev.shown()} onClick={() => void prev.copy()}>
              <Copy size={14} />
              {prev.hasSecret() && !prev.reveal() ? t("pv.copyMasked") : t("pv.copy")}
            </button>
          </>
        }
      >
        <Switch>
          <Match when={prev.current()?.st === "ready"}>
            <pre class="cfg-pre cfg-mono" tabindex="0" aria-label={t("pv.aria")}>
              {prev.shown()}
            </pre>
          </Match>
          <Match when={prev.current()?.st === "error"}>
            <div class="cfg-note err" role="alert">
              {(() => {
                const c = prev.current();
                return c && c.st === "error" ? c.msg : "";
              })()}
            </div>
          </Match>
          <Match when={true}>
            <Loading>{t("pv.generating")}</Loading>
          </Match>
        </Switch>
      </Modal>
    </Show>
  );
}
