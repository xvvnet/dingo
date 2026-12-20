import { batch, createEffect, createMemo, createSignal, on, onCleanup, type Accessor } from "solid-js";
import { createStore, produce, reconcile } from "solid-js/store";
import { DEFAULT_PROBE, LIMITS } from "./constants";
import { dropDraft, readDraft, writeDraft } from "./draft";
import type { Key, Params, Translate } from "./i18n";
import {
  copyName,
  emptyEdit,
  emptyWire,
  newGroup,
  newId,
  newNode,
  newRule,
  newRuleSet,
  normalize,
  serialize,
  str,
  takenProxyNames,
  takenSetNames,
  trim,
  uniqueName,
} from "./model";
import { clearProxyRefs, clearSetRefs, proxyRefs, refTotal, renameProxy, renameSet, setRefs } from "./refs";
import type { ConfigResponse, EditConfig, Issue, ListKey, Tab, Validation, WireConfig } from "./types";
import { ROOT_ID } from "./types";
import { nameError, validate } from "./validate";
import type { PageProps } from "../shared";

export interface BannerAction {
  key: Key;
  run: () => void;
}
export interface Banner {
  kind: "info" | "warn" | "err";
  key: Key;
  p?: Params;
  actions?: BannerAction[];
}

export interface FocusReq {
  k: string;
  f?: string;
  a?: string;
}

export type ItemLabel = "node" | "group" | "set" | "rule";
type ItemKind = "proxy" | "set" | "rule";

export interface EditorDeps {
  props: PageProps;
  t: Translate;
  confirm: (message: string) => Promise<boolean>;
  say: (message: string) => void;
}

export const errorMessage = (e: unknown, fallback: string): string => {
  if (e !== null && typeof e === "object" && "message" in e) {
    const m = (e as { message?: unknown }).message;
    if (typeof m === "string" && m) return m;
  }
  return fallback;
};
export const errorStatus = (e: unknown): number | undefined => {
  if (e !== null && typeof e === "object" && "status" in e) {
    const s = (e as { status?: unknown }).status;
    if (typeof s === "number") return s;
  }
  return undefined;
};

const touchKey = (id: string, field: string): string => `${id}\u0000${field}`;
const hhmm = (ms: number): string => {
  const d = new Date(ms);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
};

export function createEditor(deps: EditorDeps) {
  const { props, t, confirm, say } = deps;
  const notify = (message: string, kind?: "success" | "error"): void => props.notify(message, kind);
  let alive = true;
  let root: HTMLElement | undefined;

  /* ───────────── 状态 ───────────── */
  const [loading, setLoading] = createSignal(true);
  const [loadError, setLoadError] = createSignal("");
  const [tab, setTab] = createSignal<Tab>("nodes");
  const [version, setVersion] = createSignal(0);
  const [base, setBase] = createSignal(0);
  const [saved, setSaved] = createSignal<WireConfig>(emptyWire());
  const [savedJSON, setSavedJSON] = createSignal(JSON.stringify(emptyWire()));
  const [draft, setDraft] = createStore<EditConfig>(emptyEdit());
  const [saving, setSaving] = createSignal(false);
  const [banner, setBanner] = createSignal<Banner | null>(null);
  const [showAll, setShowAll] = createSignal(false);
  const [ruleFilter, setRuleFilter] = createSignal("");
  const [expanded, setExpanded] = createStore<Record<string, boolean>>({});
  const [touched, setTouched] = createStore<Record<string, boolean>>({});

  const ready = (): boolean => !loading() && !loadError();
  const serialized = createMemo(() => serialize(draft));
  const draftJSON = createMemo(() => JSON.stringify(serialized()));
  const dirty = createMemo(() => ready() && draftJSON() !== savedJSON());
  const V: Accessor<Validation> = createMemo(() => validate(draft, t));

  /* ───────────── 校验展示 ───────────── */
  const markTouched = (id: string, field: string): void => setTouched(touchKey(id, field), true);
  const shownIssues = (id: string): Issue[] => {
    const items = V().by.get(id) ?? [];
    return showAll() ? items : items.filter((i) => touched[touchKey(id, i.field)]);
  };
  const invalid = (id: string, field: string): boolean => shownIssues(id).some((i) => i.field === field);
  const hasIssues = (id: string): boolean => (V().by.get(id)?.length ?? 0) > 0;

  /* ───────────── 焦点 ───────────── */
  let pendingFocus: FocusReq | null = null;
  const find = (req: FocusReq): HTMLElement | null => {
    if (!root) return null;
    const sel = req.f ? `[data-k="${req.k}"][data-f="${req.f}"]` : req.a ? `[data-k="${req.k}"][data-a="${req.a}"]` : `[data-k="${req.k}"]`;
    return root.querySelector<HTMLElement>(sel);
  };
  const flushFocus = (retry: boolean): void => {
    const req = pendingFocus;
    if (!req || !alive) return;
    let target = find(req);
    if (!target || (target as HTMLButtonElement).disabled) {
      if (req.a === "up") target = find({ k: req.k, a: "down" });
      else if (req.a === "down") target = find({ k: req.k, a: "up" });
    }
    if (!target && retry) {
      requestAnimationFrame(() => flushFocus(false));
      return;
    }
    pendingFocus = null;
    if (target && !(target as HTMLButtonElement).disabled) {
      target.focus();
      try {
        target.scrollIntoView({ block: "nearest" });
      } catch {
        /* ignore */
      }
    }
  };
  const requestFocus = (req: FocusReq): void => {
    pendingFocus = req;
    queueMicrotask(() => flushFocus(true));
  };

  /* ───────────── 草稿持久化 ───────────── */
  let persistTimer: ReturnType<typeof setTimeout> | undefined;
  const persistNow = (): void => {
    clearTimeout(persistTimer);
    persistTimer = undefined;
    if (!alive || !ready()) return;
    if (!dirty()) dropDraft();
    else writeDraft(base(), serialized());
  };
  createEffect(
    on(
      draftJSON,
      () => {
        clearTimeout(persistTimer);
        persistTimer = setTimeout(persistNow, 250);
      },
      { defer: true },
    ),
  );

  const onBeforeUnload = (e: BeforeUnloadEvent): void => {
    persistNow();
    if (dirty()) {
      e.preventDefault();
      e.returnValue = "";
    }
  };
  const onPageHide = (): void => persistNow();
  const onVisibility = (): void => {
    if (document.visibilityState === "hidden") persistNow();
  };
  window.addEventListener("beforeunload", onBeforeUnload);
  window.addEventListener("pagehide", onPageHide);
  document.addEventListener("visibilitychange", onVisibility);

  /* 卸载 = 登出/会话失效:停止写入并清除草稿,避免泄漏到下一个登录 */
  onCleanup(() => {
    alive = false;
    clearTimeout(persistTimer);
    window.removeEventListener("beforeunload", onBeforeUnload);
    window.removeEventListener("pagehide", onPageHide);
    document.removeEventListener("visibilitychange", onVisibility);
    dropDraft();
  });

  /* ───────────── 加载 / 采用 ───────────── */
  const adopt = (ver: number, wire: WireConfig): void => {
    batch(() => {
      setVersion(ver);
      setBase(ver);
      setSaved(wire);
      setSavedJSON(JSON.stringify(wire));
      setDraft(reconcile(normalize(wire)));
    });
  };

  async function load(): Promise<void> {
    setLoading(true);
    setLoadError("");
    try {
      const r = await props.api.request<ConfigResponse>("GET", "/config");
      if (!alive) return;
      const wire = serialize(normalize(r.config));
      const ver = typeof r.version === "number" ? r.version : 0;
      adopt(ver, wire);
      let d = readDraft();
      setBanner(null);
      /* 旧版本会写入去掉密码的草稿;恢复它会在保存时悄悄清掉密码,直接丢弃 */
      if (d?.stripped) {
        dropDraft();
        d = null;
      }
      if (d) {
        const stored = d;
        const dcfg = normalize(stored.config);
        if (JSON.stringify(serialize(dcfg)) !== savedJSON()) {
          batch(() => {
            setDraft(reconcile(dcfg));
            setBase(stored.base);
            setBanner({
              kind: stored.base !== ver ? "warn" : "info",
              key: "bn.restored",
              p: { time: hhmm(stored.at), base: stored.base, ver },
              actions: [{ key: "bn.discard", run: () => void discardDraft() }],
            });
          });
        } else {
          dropDraft();
        }
      }
    } catch (e) {
      if (!alive) return;
      setLoadError(errorMessage(e, t("req.failed")));
    }
    setLoading(false);
  }

  async function discardDraft(): Promise<void> {
    if (!(await confirm(t("ld.discardConfirm")))) return;
    if (!alive) return;
    dropDraft();
    setBanner(null);
    await load();
  }

  async function revert(): Promise<void> {
    if (!dirty()) return;
    if (!(await confirm(version() > 0 ? t("rv.confirm", { v: version() }) : t("rv.confirmBlank")))) return;
    if (!alive) return;
    batch(() => {
      setDraft(reconcile(normalize(saved())));
      setShowAll(false);
      setBanner(null);
    });
    dropDraft();
    notify(t("rv.done"), "success");
  }

  /* ───────────── 保存 / 冲突 ───────────── */
  async function save(): Promise<void> {
    if (!ready() || saving() || !dirty()) return;
    setShowAll(true);
    const payload = serialized();
    const sent = JSON.stringify(payload);
    setSaving(true);
    try {
      const r = await props.api.request<ConfigResponse>("PUT", "/config", { version: base(), config: payload });
      if (!alive) return;
      const wire = serialize(normalize(r && r.config ? r.config : payload));
      const ver = typeof r.version === "number" ? r.version : base() + 1;
      batch(() => {
        const unchanged = draftJSON() === sent;
        setVersion(ver);
        setBase(ver);
        setSaved(wire);
        setSavedJSON(JSON.stringify(wire));
        /* 服务端规范化后与草稿不同(且保存期间没有新的修改):采用规范化结果 */
        if (unchanged && JSON.stringify(wire) !== sent) setDraft(reconcile(normalize(wire)));
        setBanner(null);
        setSaving(false);
      });
      persistNow();
      const n = V().list.length;
      notify(n ? t("sv.doneIssues", { v: ver, n }) : t("sv.done", { v: ver }), "success");
      say(t("sv.done", { v: ver }));
    } catch (e) {
      if (!alive) return;
      setSaving(false);
      const msg = errorMessage(e, t("req.failed"));
      notify(msg, "error");
      await diagnoseSaveFailure(msg);
    }
  }

  async function diagnoseSaveFailure(msg: string): Promise<void> {
    try {
      const r = await props.api.request<ConfigResponse>("GET", "/config");
      if (!alive) return;
      if (typeof r.version === "number" && r.version !== base()) {
        const remote = { version: r.version, wire: serialize(normalize(r.config)) };
        setBanner({
          kind: "warn",
          key: "bn.conflict",
          p: { ver: remote.version, base: base() },
          actions: [
            { key: "bn.loadLatest", run: () => void takeRemote(remote) },
            { key: "bn.keepOverwrite", run: () => rebase(remote) },
          ],
        });
        return;
      }
    } catch {
      /* 回退到普通错误 */
    }
    setBanner({ kind: "err", key: "bn.saveFailed", p: { msg }, actions: [{ key: "bn.retry", run: () => void save() }] });
  }

  async function takeRemote(remote: { version: number; wire: WireConfig }): Promise<void> {
    if (dirty() && !(await confirm(t("sv.takeConfirm", { v: remote.version })))) return;
    if (!alive) return;
    adopt(remote.version, remote.wire);
    dropDraft();
    setBanner(null);
  }

  function rebase(remote: { version: number; wire: WireConfig }): void {
    batch(() => {
      setVersion(remote.version);
      setBase(remote.version);
      setSaved(remote.wire);
      setSavedJSON(JSON.stringify(remote.wire));
      setBanner({ kind: "info", key: "bn.rebased", p: { v: remote.version } });
    });
    persistNow();
  }

  /* ───────────── 修改草稿 ───────────── */
  function editList<K extends ListKey>(key: K, id: string, fn: (item: EditConfig[K][number]) => void): void {
    setDraft(
      produce((d) => {
        const item = (d[key] as unknown as Array<EditConfig[K][number] & { id: string }>).find((x) => x.id === id);
        if (item) fn(item);
      }),
    );
  }
  const editNode = (id: string, fn: (n: EditConfig["nodes"][number]) => void): void => editList("nodes", id, fn);
  const editGroup = (id: string, fn: (g: EditConfig["groups"][number]) => void): void => editList("groups", id, fn);
  const editSet = (id: string, fn: (s: EditConfig["ruleSets"][number]) => void): void => editList("ruleSets", id, fn);
  const editRule = (id: string, fn: (r: EditConfig["rules"][number]) => void): void => editList("rules", id, fn);
  const editRoot = (fn: (d: EditConfig) => void): void => setDraft(produce(fn));

  const itemName = (list: ListKey, id: string): string => {
    const item = (draft[list] as ReadonlyArray<{ id: string; name?: string }>).find((x) => x.id === id);
    return trim(item?.name);
  };

  /* 名称输入:失焦/回车提交,级联更新引用。返回应显示的文本(校验失败则回到原值) */
  function commitName(kind: "proxy" | "set", list: "nodes" | "groups" | "ruleSets", id: string, raw: string): string {
    const current = str((draft[list] as ReadonlyArray<{ id: string; name: string }>).find((x) => x.id === id)?.name);
    const oldName = trim(current);
    const v = trim(raw);
    const setName = (name: string): void => editList(list, id, (item) => void ((item as { name: string }).name = name));
    if (v === oldName) {
      if (current !== v) setName(v);
      return v;
    }
    let e = nameError(v, t);
    if (!e) {
      const taken = kind === "set" ? takenSetNames(draft) : takenProxyNames(draft);
      if (taken.has(v)) e = t("v.name.used", { n: v });
    }
    if (e) {
      notify(e, "error");
      markTouched(id, "name");
      return current;
    }
    let n = 0;
    editRoot((d) => {
      if (oldName) n = kind === "set" ? renameSet(d, oldName, v) : renameProxy(d, oldName, v);
      const item = (d[list] as unknown as Array<{ id: string; name: string }>).find((x) => x.id === id);
      if (item) item.name = v;
    });
    if (n) notify(t("refs.updated", { n }), "success");
    return v;
  }

  /* 删除确认 */
  async function removeItem(kind: ItemKind, list: ListKey, id: string, label: ItemLabel): Promise<void> {
    const name = kind === "rule" ? "" : itemName(list, id);
    const lb = t(`lb.${label}`);
    const refs = kind === "proxy" && name ? proxyRefs(draft, name) : kind === "set" && name ? { ...setRefs(draft, name), groups: 0, nodes: 0, fallback: 0 } : null;
    if (refs && refTotal(refs) > 0) {
      const list2 = kind === "set" ? t("refs.setRules", { n: refs.rules }) : t("refs.list", { ...refs });
      if (!(await confirm(t("rm.confirmRefs", { name, list: list2 })))) return;
    } else if (kind !== "rule") {
      if (!(await confirm(name ? t("rm.confirm", { label: lb, name }) : t("rm.confirmNoName", { label: lb })))) return;
    }
    if (!alive) return;
    editRoot((d) => {
      const items = d[list] as unknown as Array<{ id: string }>;
      const i = items.findIndex((x) => x.id === id);
      if (i < 0) return;
      items.splice(i, 1);
      if (kind === "proxy" && name) clearProxyRefs(d, name);
      if (kind === "set" && name) clearSetRefs(d, name);
    });
    say(t("rm.done", { label: lb }));
  }

  function moveItem(list: ListKey, id: string, delta: number, dir: string): void {
    let to = -1;
    let total = 0;
    editRoot((d) => {
      const items = d[list] as unknown as Array<{ id: string }>;
      const i = items.findIndex((x) => x.id === id);
      const j = i + delta;
      total = items.length;
      if (i < 0 || j < 0 || j >= items.length) return;
      const [item] = items.splice(i, 1);
      if (item) items.splice(j, 0, item);
      to = j;
    });
    if (to < 0) return;
    requestFocus({ k: id, a: dir });
    say(t("moved", { n: to + 1, total }));
  }

  /* 拖动排序(规则):把 fromId 放到 toId 之前/之后 */
  function dropRule(fromId: string, toId: string, before: boolean): void {
    let to = -1;
    let total = 0;
    editRoot((d) => {
      const from = d.rules.findIndex((x) => x.id === fromId);
      if (from < 0 || fromId === toId) return;
      const [item] = d.rules.splice(from, 1);
      const target = d.rules.findIndex((x) => x.id === toId);
      if (!item || target < 0) return;
      to = target + (before ? 0 : 1);
      d.rules.splice(to, 0, item);
      total = d.rules.length;
    });
    if (to < 0) return;
    requestFocus({ k: fromId, a: "grip" });
    say(t("moved", { n: to + 1, total }));
  }

  function duplicate(list: ListKey, id: string): void {
    let createdId = "";
    editRoot((d) => {
      const items = d[list] as unknown as Array<{ id: string; name?: string }>;
      const i = items.findIndex((x) => x.id === id);
      const src = items[i];
      if (i < 0 || !src) return;
      const copy = JSON.parse(JSON.stringify(src)) as { id: string; name?: string };
      copy.id = newId();
      if (list === "nodes" || list === "groups") copy.name = copyName(trim(copy.name) || t(`def.${list === "nodes" ? "node" : "group"}`), t("copy.suffix"), takenProxyNames(d));
      if (list === "ruleSets") copy.name = copyName(trim(copy.name) || t("def.set"), t("copy.suffix"), takenSetNames(d));
      items.splice(i + 1, 0, copy);
      createdId = copy.id;
    });
    if (!createdId) return;
    setExpanded(createdId, true);
    requestFocus({ k: createdId, f: list === "rules" ? "value" : "name" });
  }

  const full = (list: ListKey): boolean => draft[list].length >= LIMITS[list];

  function addNode(type: string): void {
    if (full("nodes")) return;
    const n = newNode(type, uniqueName(t("def.node"), takenProxyNames(draft)));
    setDraft("nodes", draft.nodes.length, n);
    setExpanded(n.id, true);
    requestFocus({ k: n.id, f: "server" });
  }
  function addGroup(): void {
    if (full("groups")) return;
    const g = newGroup(uniqueName(t("def.group"), takenProxyNames(draft)), DEFAULT_PROBE);
    setDraft("groups", draft.groups.length, g);
    setExpanded(g.id, true);
    requestFocus({ k: g.id, f: "name" });
  }
  function addSet(): void {
    if (full("ruleSets")) return;
    const s = newRuleSet(uniqueName(t("def.set"), takenSetNames(draft)));
    setDraft("ruleSets", draft.ruleSets.length, s);
    setExpanded(s.id, true);
    requestFocus({ k: s.id, f: "name" });
  }
  function addRule(): void {
    if (full("rules")) return;
    const r = newRule(draft);
    setRuleFilter("");
    setDraft("rules", draft.rules.length, r);
    requestFocus({ k: r.id, f: "value" });
  }

  /* 代理组成员 */
  function addMember(id: string, name: string): void {
    editGroup(id, (g) => void g.proxies.push(name));
    markTouched(id, "proxies");
    requestFocus({ k: id, f: "proxies" });
  }
  function removeMember(id: string, i: number): void {
    editGroup(id, (g) => void g.proxies.splice(i, 1));
    requestFocus({ k: id, f: "proxies" });
  }
  function moveMember(id: string, i: number, delta: number): void {
    const j = i + delta;
    let moved = false;
    editGroup(id, (g) => {
      if (j < 0 || j >= g.proxies.length) return;
      const [m] = g.proxies.splice(i, 1);
      if (m !== undefined) g.proxies.splice(j, 0, m);
      moved = true;
    });
    if (moved) requestFocus({ k: id, a: `${delta < 0 ? "mu" : "md"}${j}` });
  }

  /* 点击「N 个问题」:定位到第一个问题 */
  function jumpToIssue(): void {
    setShowAll(true);
    const it = V().list[0];
    if (!it) return;
    batch(() => {
      setTab(it.tab);
      if (it.id !== ROOT_ID) setExpanded(it.id, true);
    });
    requestFocus({ k: it.id, f: it.field });
  }

  const toggleExpanded = (id: string): void => setExpanded(id, !expanded[id]);

  return {
    setRoot: (el: HTMLElement | undefined): void => {
      root = el;
    },
    draft,
    serialized,
    saved,
    version,
    base,
    loading,
    loadError,
    ready,
    tab,
    setTab,
    saving,
    banner,
    dirty,
    validation: V,
    showAll,
    ruleFilter,
    setRuleFilter,
    expanded,
    toggleExpanded,
    markTouched,
    shownIssues,
    invalid,
    hasIssues,
    requestFocus,
    persistNow,
    load,
    save,
    revert,
    jumpToIssue,
    editNode,
    editGroup,
    editSet,
    editRule,
    editRoot,
    commitName,
    removeItem,
    moveItem,
    dropRule,
    duplicate,
    addNode,
    addGroup,
    addSet,
    addRule,
    addMember,
    removeMember,
    moveMember,
    full,
  };
}

export type Editor = ReturnType<typeof createEditor>;
