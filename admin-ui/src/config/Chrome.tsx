import { FileCode2, Save, Undo2 } from "lucide-solid";
import { For, Show, type JSX } from "solid-js";
import { TABS } from "./constants";
import { useEnv } from "./env";
import type { Key } from "./i18n";
import type { IssueTab, Tab } from "./types";

/* 页头:标题、保存状态、问题计数、预览/撤销/保存 */
export function Header(): JSX.Element {
  const { t, ed, prev } = useEnv();
  const based = (): string => t("based", { v: ed.base() });
  const status = (): string =>
    ed.loading()
      ? t("loading")
      : ed.loadError()
        ? t("loadFailedShort")
        : ed.saving()
          ? t("saving")
          : ed.dirty()
            ? t("status.dirty", { base: based() })
            : t("status.saved", { label: ed.version() > 0 ? t("ver", { v: ed.version() }) : t("unsaved") });
  const issueCount = (): number => (ed.ready() ? ed.validation().list.length : 0);

  return (
    <header class="page-header cfg-head">
      <div class="cfg-headline">
        <h2 class="cfg-title">{t("title")}</h2>
        <div class="cfg-status">
          <span class={`cfg-dot${ed.saving() ? " busy" : ed.dirty() ? " dirty" : ""}`} aria-hidden="true" />
          <span>{status()}</span>
          <Show when={issueCount() > 0}>
            <button type="button" class="cfg-pill" aria-label={t("issues.jump", { n: issueCount() })} onClick={() => ed.jumpToIssue()}>
              {t("issues", { n: issueCount() })}
            </button>
          </Show>
        </div>
      </div>
      <div class="toolbar cfg-actions">
        <button type="button" class="cfg-btn" disabled={!ed.ready()} onClick={() => prev.open("draft")}>
          <FileCode2 size={14} />
          {t("btn.preview")}
        </button>
        <button type="button" class="cfg-btn" disabled={!ed.dirty() || ed.saving()} onClick={() => void ed.revert()}>
          <Undo2 size={14} />
          {t("btn.revert")}
        </button>
        <button type="button" class="primary cfg-btn" disabled={!ed.dirty() || ed.saving()} onClick={() => void ed.save()}>
          <Save size={14} />
          {ed.saving() ? t("saving") : t("btn.save")}
        </button>
      </div>
    </header>
  );
}

/* 横幅只保存「词典键 + 参数」,切换语言时按新语言重绘 */
export function BannerView(): JSX.Element {
  const { t, ed } = useEnv();
  return (
    <Show when={ed.banner()}>
      {(b) => (
        <div class={`cfg-banner ${b().kind}`} role={b().kind === "info" ? "status" : "alert"}>
          <div class="t">{t(b().key, b().p)}</div>
          <div class="a">
            <For each={b().actions ?? []}>
              {(a) => (
                <button type="button" class="cfg-btn sm" onClick={() => a.run()}>
                  {t(a.key)}
                </button>
              )}
            </For>
          </div>
        </div>
      )}
    </Show>
  );
}

export function Tabs(): JSX.Element {
  const { t, ed } = useEnv();
  const count = (tab: Tab): number | null =>
    tab === "nodes"
      ? ed.draft.nodes.length
      : tab === "groups"
        ? ed.draft.groups.length
        : tab === "sets"
          ? ed.draft.ruleSets.length
          : tab === "rules"
            ? ed.draft.rules.length
            : null;
  const bad = (tab: Tab): number => (tab === "publish" ? 0 : ed.validation().tabs[tab as IssueTab]);
  let list: HTMLDivElement | undefined;

  const onKeyDown = (e: KeyboardEvent, tab: Tab): void => {
    const i = TABS.indexOf(tab);
    let j = -1;
    if (e.key === "ArrowRight") j = (i + 1) % TABS.length;
    else if (e.key === "ArrowLeft") j = (i + TABS.length - 1) % TABS.length;
    else if (e.key === "Home") j = 0;
    else if (e.key === "End") j = TABS.length - 1;
    if (j < 0) return;
    e.preventDefault();
    const next = TABS[j];
    if (!next) return;
    ed.setTab(next);
    list?.querySelector<HTMLElement>(`[data-t="${next}"]`)?.focus();
  };

  return (
    <div ref={list} class="cfg-tabs" role="tablist" aria-label={t("tabs.label")}>
      <For each={TABS}>
        {(tab) => (
          <button
            type="button"
            class="cfg-tab"
            role="tab"
            id={`cfg-tab-${tab}`}
            aria-selected={ed.tab() === tab}
            aria-controls="cfg-panel"
            tabindex={ed.tab() === tab ? 0 : -1}
            data-t={tab}
            onClick={() => ed.setTab(tab)}
            onKeyDown={(e) => onKeyDown(e, tab)}
          >
            {t(`tab.${tab}` as Key)}
            <Show when={(count(tab) ?? 0) > 0}>
              <span class="cfg-cnt">{count(tab)}</span>
            </Show>
            <Show when={ed.ready() && bad(tab) > 0}>
              <span class="cfg-bad" title={t("issues", { n: bad(tab) })} role="img" aria-label={t("issues", { n: bad(tab) })} />
            </Show>
          </button>
        )}
      </For>
    </div>
  );
}
