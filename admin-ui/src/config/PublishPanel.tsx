import { FileCode2, Rocket } from "lucide-solid";
import { For, Show, createEffect, type JSX } from "solid-js";
import { DeployProgress } from "./DeployProgress";
import { useEnv } from "./env";
import { Chip, Empty, Loading } from "./ui";

export function PublishPanel(): JSX.Element {
  const { t, ed, pub, prev } = useEnv();
  const savedLabel = (): string => (ed.version() > 0 ? t("ver", { v: ed.version() }) : t("unsaved"));
  let allBox: HTMLInputElement | undefined;
  createEffect(() => {
    const total = pub.visibleUsers().length;
    const sel = pub.selectedVisible();
    if (!allBox) return;
    allBox.checked = total > 0 && sel === total;
    allBox.indeterminate = sel > 0 && sel < total;
  });
  const selectedCount = (): number => pub.selected().size;
  const issues = () => pub.savedIssues();

  return (
    <Show when={!(pub.usersLoading() && pub.users().length === 0)} fallback={<Loading>{t("pub.usersLoading")}</Loading>}>
      <div class="cfg-pane panel">
        <div class="cfg-ph">
          <h3>{t("pub.title")}</h3>
          <Chip>{savedLabel()}</Chip>
          <span class="cfg-sub" />
          <button type="button" class="cfg-btn sm" disabled={ed.version() === 0} onClick={() => prev.open("saved")}>
            <FileCode2 size={14} />
            {t("pub.previewSaved")}
          </button>
        </div>

        <Show when={ed.version() === 0}>
          <div class="cfg-note warn" role="status">
            {t("pub.noSaved")}
          </div>
        </Show>
        <Show when={ed.version() > 0 && ed.dirty()}>
          <div class="cfg-note warn" role="status">
            {t("pub.dirty", { v: ed.version() })}
          </div>
        </Show>
        <Show when={ed.version() > 0 && issues().list.length > 0}>
          <div class="cfg-note warn" role="alert">
            {t("pub.savedIssues", { n: issues().list.length, msg: issues().list[0]?.msg ?? "" })}
          </div>
        </Show>
        <Show when={pub.publishError()}>
          <div class="cfg-note err" role="alert">
            {pub.publishError()}
          </div>
        </Show>
        <Show when={pub.lastPublish()}>
          {(last) => (
            <div class="cfg-note ok" role="status">
              {t("pub.done", { v: last().version, n: last().count })}
            </div>
          )}
        </Show>
        <Show when={pub.usersError()}>
          <div class="cfg-note err" role="alert">
            {t("pub.usersFailed", { msg: pub.usersError() })}{" "}
            <button type="button" class="cfg-btn sm" onClick={() => void pub.reloadUsers()}>
              {t("pub.usersRetry")}
            </button>
          </div>
        </Show>

        <div class="cfg-bar">
          <label class="cfg-nr">
            <input
              ref={allBox}
              type="checkbox"
              aria-label={t("pub.allAria")}
              disabled={pub.visibleUsers().length === 0}
              onChange={(e) => pub.toggleAllVisible(e.currentTarget.checked)}
            />
            {t("pub.all")}
          </label>
          <input
            type="search"
            class="cfg-in cfg-search"
            placeholder={t("pub.search")}
            aria-label={t("pub.search")}
            autocomplete="off"
            value={pub.query()}
            onInput={(e) => pub.setQuery(e.currentTarget.value)}
          />
          <span class="sp" />
          <span class="cfg-sub" aria-live="polite">
            {t("pub.selected", { n: selectedCount(), total: pub.users().length })}
          </span>
        </div>

        <Show when={pub.users().length > 0} fallback={<Empty>{t("pub.noUsers")}</Empty>}>
          <Show when={pub.visibleUsers().length > 0} fallback={<Empty>{t("pub.noMatch")}</Empty>}>
            <ul class="cfg-users">
              <For each={pub.visibleUsers()}>
                {(u) => (
                  <li classList={{ off: u.disabled }}>
                    <label>
                      <input type="checkbox" checked={pub.isSelected(u.email)} onChange={(e) => pub.toggleUser(u.email, e.currentTarget.checked)} />
                      <span class="e" title={u.email}>
                        {u.email}
                      </span>
                      <Show when={u.disabled}>
                        <Chip tone="grey">{t("pub.disabled")}</Chip>
                      </Show>
                      <Show when={typeof u.revision === "number"}>
                        <span class="r">{t("pub.revision", { n: u.revision })}</span>
                      </Show>
                    </label>
                  </li>
                )}
              </For>
            </ul>
          </Show>
        </Show>

        <div class="cfg-foot">
          <span class="sp" />
          <button
            type="button"
            class="primary cfg-btn"
            disabled={pub.publishing() || selectedCount() === 0 || ed.version() === 0}
            onClick={() => void pub.publish()}
          >
            <Rocket size={14} />
            {pub.publishing() ? t("pub.btnBusy") : selectedCount() ? t("pub.btnN", { n: selectedCount() }) : t("pub.btn")}
          </button>
        </div>
      </div>
      <Show when={pub.dep()}>{(d) => <DeployProgress dep={d()} />}</Show>
    </Show>
  );
}
