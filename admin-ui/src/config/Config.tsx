import { RefreshCw } from "lucide-solid";
import { Match, Switch, createEffect, createSignal, on, onCleanup, onMount, type JSX } from "solid-js";
import type { PageProps } from "../shared";
import { BannerView, Header, Tabs } from "./Chrome";
import { ConfirmDialog } from "./Modal";
import { createConfirm } from "./confirm";
import { createEditor } from "./editor";
import { EnvContext, type Env } from "./env";
import { GroupsPanel } from "./GroupsPanel";
import { makeTranslate } from "./i18n";
import { NodesPanel } from "./NodesPanel";
import { PreviewDialog } from "./PreviewDialog";
import { PublishPanel } from "./PublishPanel";
import { createPreview } from "./preview";
import { createPublish } from "./publish";
import { RulesPanel } from "./RulesPanel";
import { SetsPanel } from "./SetsPanel";
import { Loading } from "./ui";
import "./config.css";

/* 配置页:节点 / 代理组 / 规则组 / 规则 / 发布。
 * - 路由隐藏时保持挂载(草稿、展开状态、轮询状态都不丢),props.active() 为假时暂停轮询;
 * - 卸载等同于登出/会话失效:停止写入并删除本地草稿(键与结构沿用旧版 dingo.admin.config-draft.v1);
 * - 语言通过 props.lang() 原地切换,不需要重新挂载。 */
export function Config(props: PageProps): JSX.Element {
  const t = makeTranslate(() => props.lang());
  const confirm = createConfirm();

  /* 屏幕阅读器播报(状态变化、移动结果等) */
  const [live, setLive] = createSignal("");
  let alive = true;
  let liveTimer: ReturnType<typeof setTimeout> | undefined;
  const say = (message: string): void => {
    setLive("");
    clearTimeout(liveTimer);
    liveTimer = setTimeout(() => alive && setLive(message), 30);
  };
  onCleanup(() => {
    alive = false;
    clearTimeout(liveTimer);
  });

  const ed = createEditor({ props, t, confirm: confirm.ask, say });
  const prev = createPreview({ props, t, ed });
  const pub = createPublish({ props, t, ed, confirm: confirm.ask, say });
  const env: Env = { t, lang: () => props.lang(), ed, pub, prev, confirm, notify: (m, k) => props.notify(m, k), say, api: props.api, go: (route, params) => props.go(route, params) };

  const modalOpen = (): boolean => confirm.request() !== null || prev.source() !== null;
  // Portals live outside the hidden route, including when navigating via browser history.
  createEffect(on(props.active, active => {
    if (active) return;
    confirm.settle(false);
    prev.close();
  }));
  /* Ctrl/Cmd+S 保存。监听 window 而不是页面根节点:点掉横幅按钮后焦点落到 body 上也照样可用;
   * 页面被隐藏(路由切走)时不响应,浏览器自己的「保存网页」照常。 */
  const onKeyDown = (e: KeyboardEvent): void => {
    if (!props.active() || e.defaultPrevented) return;
    if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "s") {
      e.preventDefault();
      if (!modalOpen()) void ed.save();
    }
  };
  onMount(() => {
    window.addEventListener("keydown", onKeyDown);
    void ed.load();
  });
  onCleanup(() => window.removeEventListener("keydown", onKeyDown));

  return (
    <EnvContext.Provider value={env}>
      <section ref={(el) => ed.setRoot(el)} class="page cfg" lang={props.lang() === "en" ? "en" : "zh-CN"} classList={{ en: props.lang() === "en" }}>
        <div class="cfg-sr" role="status" aria-live="polite">
          {live()}
        </div>
        {/* 弹窗打开时主体不可交互(inert),焦点留在弹窗里 */}
        <div class="cfg-main" inert={modalOpen()}>
          <Header />
          <BannerView />
          <Tabs />
          <div class="cfg-panel" id="cfg-panel" role="tabpanel" aria-labelledby={`cfg-tab-${ed.tab()}`} tabindex="-1">
            <Switch>
              <Match when={ed.loading()}>
                <Loading>{t("ld.config")}</Loading>
              </Match>
              <Match when={ed.loadError()}>
                <div class="cfg-pane panel">
                  <div class="cfg-note err" role="alert">
                    {t("ld.failed", { msg: ed.loadError() })}
                  </div>
                  <button type="button" class="cfg-btn" onClick={() => void ed.load()}>
                    <RefreshCw size={14} />
                    {t("ld.reload")}
                  </button>
                </div>
              </Match>
              <Match when={ed.tab() === "nodes"}>
                <NodesPanel />
              </Match>
              <Match when={ed.tab() === "groups"}>
                <GroupsPanel />
              </Match>
              <Match when={ed.tab() === "sets"}>
                <SetsPanel />
              </Match>
              <Match when={ed.tab() === "rules"}>
                <RulesPanel />
              </Match>
              <Match when={ed.tab() === "publish"}>
                <PublishPanel />
              </Match>
            </Switch>
          </div>
        </div>
        <PreviewDialog />
        <ConfirmDialog />
      </section>
    </EnvContext.Provider>
  );
}
