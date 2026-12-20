import { createEffect, createMemo, createSignal, onCleanup, untrack } from "solid-js";
import {
  buildTargets,
  cleanDevices,
  deployModel,
  pollDelay,
  type DeployDevice,
  type DeployTarget,
} from "./deploy";
import type { Editor } from "./editor";
import { errorMessage, errorStatus } from "./editor";
import type { Translate } from "./i18n";
import { normalize } from "./model";
import type { PublishResponse } from "./types";
import { validate } from "./validate";
import type { PageProps } from "../shared";

export interface DeployState {
  id: number;
  version: number;
  targets: DeployTarget[];
  devices: DeployDevice[] | null;
  at: number;
  /* true = 返回了无法识别的数据;字符串 = 请求失败信息 */
  error: string | true | null;
  unsupported: boolean;
  said: boolean;
}

export interface PublishDeps {
  props: PageProps;
  t: Translate;
  ed: Editor;
  confirm: (message: string) => Promise<boolean>;
  say: (message: string) => void;
}

export function createPublish({ props, t, ed, confirm, say }: PublishDeps) {
  let alive = true;
  const [selected, setSelected] = createSignal<ReadonlySet<string>>(new Set());
  const [query, setQuery] = createSignal("");
  const [publishing, setPublishing] = createSignal(false);
  const [lastPublish, setLastPublish] = createSignal<{ version: number; count: number } | null>(null);
  const [publishError, setPublishError] = createSignal("");
  const [usersLoading, setUsersLoading] = createSignal(false);
  const [usersError, setUsersError] = createSignal("");
  const [dep, setDep] = createSignal<DeployState | null>(null);
  const [visible, setVisible] = createSignal(document.visibilityState !== "hidden");

  /* ── 用户列表(来自宿主;为空时请求一次刷新) ── */
  const users = createMemo(() => [...props.users()].sort((a, b) => a.email.localeCompare(b.email)));
  const visibleUsers = createMemo(() => {
    const q = query().trim().toLowerCase();
    return users().filter((u) => !q || u.email.toLowerCase().includes(q));
  });
  let usersTried = false;
  async function reloadUsers(): Promise<void> {
    usersTried = true;
    setUsersLoading(true);
    setUsersError("");
    try {
      await props.refreshUsers();
    } catch (e) {
      if (alive) setUsersError(errorMessage(e, t("req.failed")));
    } finally {
      if (alive) setUsersLoading(false);
    }
  }
  createEffect(() => {
    if (ed.tab() === "publish" && ed.ready() && props.users().length === 0 && !usersTried) void untrack(reloadUsers);
  });
  /* 已不存在的用户不再保留选中状态 */
  createEffect(() => {
    const emails = new Set(props.users().map((u) => u.email));
    const cur = untrack(selected);
    if (props.users().length && [...cur].some((e) => !emails.has(e))) setSelected(new Set([...cur].filter((e) => emails.has(e))));
  });

  const isSelected = (email: string): boolean => selected().has(email);
  const toggleUser = (email: string, on: boolean): void => {
    const next = new Set(selected());
    if (on) next.add(email);
    else next.delete(email);
    setSelected(next);
  };
  const selectedVisible = (): number => visibleUsers().filter((u) => selected().has(u.email)).length;
  const toggleAllVisible = (on: boolean): void => {
    const next = new Set(selected());
    visibleUsers().forEach((u) => (on ? next.add(u.email) : next.delete(u.email)));
    setSelected(next);
  };

  /* 已保存版本自身的问题(发布的是已保存版本) */
  const savedIssues = createMemo(() => validate(normalize(ed.saved()), t));

  /* ── 部署进度 ── */
  let seq = 0;
  let pollTimer: ReturnType<typeof setTimeout> | undefined;
  let pollReq = 0;
  let fails = 0;
  const patch = (id: number, p: Partial<DeployState>): void => {
    setDep((d) => (d && d.id === id ? { ...d, ...p } : d));
  };

  const wanted = createMemo(() => {
    const d = dep();
    return !!(d && !d.unsupported && ed.tab() === "publish" && ed.ready() && props.active() && visible());
  });
  const depId = createMemo(() => dep()?.id);

  const stopPoll = (): void => {
    clearTimeout(pollTimer);
    pollTimer = undefined;
    pollReq += 1;
  };

  function pollNow(): void {
    const cur = dep();
    if (!cur) return;
    const id = cur.id;
    const my = ++pollReq;
    pollTimer = undefined;
    const live = (): boolean => alive && my === pollReq && dep()?.id === id;
    const next = (): void => {
      if (!wanted()) return;
      pollTimer = setTimeout(() => {
        pollTimer = undefined;
        if (alive && wanted()) pollNow();
      }, pollDelay(fails));
    };
    props.api.request<unknown>("GET", "/live?watch=0").then(
      (r) => {
        if (!live()) return;
        const ds = cleanDevices(r);
        if (ds) {
          fails = 0;
          patch(id, { devices: ds, at: Date.now(), error: null });
          const now = dep();
          if (now) {
            const m = deployModel(now.targets, ds);
            if (m.total && m.counts.applied === m.total && !now.said) {
              patch(id, { said: true });
              say(t("dep.allDone", { v: now.version }));
            }
          }
        } else {
          fails += 1;
          patch(id, { error: true });
        }
        next();
      },
      (e: unknown) => {
        if (!live()) return;
        if (errorStatus(e) === 404) {
          patch(id, { unsupported: true });
          return;
        }
        fails += 1;
        patch(id, { error: errorMessage(e, t("req.failed")) });
        next();
      },
    );
  }

  /* 只有发布页可见、路由激活、页面未隐藏时轮询;切走/隐藏/卸载即停止,过期响应一律丢弃 */
  createEffect(() => {
    const on = wanted();
    const id = depId();
    untrack(() => {
      stopPoll();
      if (on && id !== undefined) pollNow();
    });
  });

  const onVisibility = (): void => {
    setVisible(document.visibilityState !== "hidden");
  };
  document.addEventListener("visibilitychange", onVisibility);
  onCleanup(() => {
    alive = false;
    stopPoll();
    document.removeEventListener("visibilitychange", onVisibility);
  });

  function refreshDeploy(): void {
    const d = dep();
    if (!d) return;
    fails = 0;
    stopPoll();
    if (d.unsupported) patch(d.id, { unsupported: false });
    else if (wanted()) pollNow();
  }

  function startDeploy(version: number, emails: readonly string[], response: unknown): void {
    stopPoll();
    fails = 0;
    seq += 1;
    setDep({
      id: seq,
      version,
      targets: buildTargets(emails, response),
      devices: null,
      at: 0,
      error: null,
      unsupported: false,
      said: false,
    });
  }

  /* ── 发布 ── */
  async function publish(): Promise<void> {
    if (publishing()) return;
    const emails = [...selected()];
    const version = ed.version();
    if (!emails.length || version === 0) return;
    const note = ed.dirty() ? t("pub.note") : "";
    const list = t("pub.list", { emails: emails.join("\n") });
    if (!(await confirm(t("pub.confirm", { v: version, n: emails.length, list, note })))) return;
    if (!alive) return;
    setPublishing(true);
    setPublishError("");
    setLastPublish(null);
    try {
      const r = await props.api.request<PublishResponse>("POST", "/config/publish", { version, emails });
      if (!alive) return;
      const n = typeof r.published === "number" ? r.published : emails.length;
      setLastPublish({ version, count: n });
      startDeploy(version, emails, r);
      props.notify(t("pub.toast", { n }), "success");
      say(t("pub.toast", { n }));
    } catch (e) {
      if (!alive) return;
      const msg = errorMessage(e, t("req.failed"));
      setPublishError(msg);
      props.notify(msg, "error");
    } finally {
      if (alive) setPublishing(false);
    }
  }

  return {
    users,
    visibleUsers,
    query,
    setQuery,
    selected,
    isSelected,
    toggleUser,
    selectedVisible,
    toggleAllVisible,
    publishing,
    lastPublish,
    publishError,
    usersLoading,
    usersError,
    reloadUsers,
    savedIssues,
    dep,
    refreshDeploy,
    publish,
  };
}

export type Publisher = ReturnType<typeof createPublish>;
