import { createRoot, createSignal } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PageProps } from "../shared";
import { createConfirm } from "./confirm";
import { DRAFT_KEY } from "./constants";
import { createEditor } from "./editor";
import { makeTranslate } from "./i18n";
import type { WireConfig } from "./types";

/* 没有 DOM 环境:只桩出编辑器需要的最少全局对象,验证状态机本身 */
class Target {
  readonly handlers = new Map<string, Set<(e: unknown) => void>>();
  addEventListener(type: string, fn: (e: unknown) => void) {
    (this.handlers.get(type) ?? this.handlers.set(type, new Set()).get(type)!).add(fn);
  }
  removeEventListener(type: string, fn: (e: unknown) => void) {
    this.handlers.get(type)?.delete(fn);
  }
  count(type: string) {
    return this.handlers.get(type)?.size ?? 0;
  }
}

const wire = (over: Partial<WireConfig> = {}): WireConfig => ({
  nodes: [{ name: "hk", type: "anytls", server: "hk.example.com", port: 443, password: "pw", udp: true }],
  groups: [{ name: "auto", type: "fallback", proxies: ["hk"], url: "https://www.gstatic.com/generate_204", interval: 300 }],
  ruleSets: [],
  rules: [{ type: "DOMAIN-SUFFIX", value: "example.com", target: "auto" }],
  fallback: "DIRECT",
  ipv6: false,
  ...over,
});

interface Call {
  method: string;
  path: string;
  body?: unknown;
}

const sent = (c: Call): WireConfig => (c.body as { config: WireConfig }).config;
const tick = () => new Promise((r) => setTimeout(r, 0));

function setup(responses: Array<(call: Call) => unknown>) {
  const store = new Map<string, string>();
  const win = new Target();
  const doc = Object.assign(new Target(), { visibilityState: "visible" });
  vi.stubGlobal("window", win);
  vi.stubGlobal("document", doc);
  vi.stubGlobal("sessionStorage", {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  });
  const calls: Call[] = [];
  const queue = [...responses];
  const notify = vi.fn();
  const api = {
    request: vi.fn(async (method: string, path: string, body?: unknown) => {
      const call = { method, path, body };
      calls.push(call);
      const next = queue.shift();
      if (!next) throw new Error(`unexpected request ${method} ${path}`);
      return next(call);
    }),
  };
  const props = {
    api,
    lang: () => "en" as const,
    users: () => [],
    active: () => true,
    notify,
    refreshUsers: async () => undefined,
    go: () => undefined,
    params: () => ({}),
  } as unknown as PageProps;
  const [lang, setLang] = createSignal<"zh" | "en">("en");
  let dispose: () => void = () => undefined;
  const handle = createRoot((d) => {
    dispose = d;
    const t = makeTranslate(lang);
    const confirm = createConfirm();
    const say = vi.fn();
    const ed = createEditor({ props, t, confirm: confirm.ask, say });
    return { ed, confirm, say };
  });
  return { ...handle, calls, notify, store, win, doc, setLang, dispose: () => dispose() };
}

class Conflict extends Error {
  status = 409;
}

beforeEach(() => {
  vi.stubGlobal("queueMicrotask", (fn: () => void) => void Promise.resolve().then(fn));
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("editor", () => {
  it("loads the saved configuration and starts clean", async () => {
    const s = setup([() => ({ version: 4, config: wire() })]);
    await s.ed.load();
    expect(s.ed.ready()).toBe(true);
    expect(s.ed.version()).toBe(4);
    expect(s.ed.dirty()).toBe(false);
    expect(s.ed.draft.nodes).toHaveLength(1);
    expect(s.ed.validation().list).toEqual([]);
    s.dispose();
  });

  it("reports a load failure and can retry", async () => {
    const s = setup([
      () => {
        throw new Error("boom");
      },
      () => ({ version: 1, config: wire() }),
    ]);
    await s.ed.load();
    expect(s.ed.loadError()).toBe("boom");
    expect(s.ed.ready()).toBe(false);
    await s.ed.load();
    expect(s.ed.ready()).toBe(true);
    s.dispose();
  });

  it("tracks edits, validation and saves against the loaded version", async () => {
    const s = setup([() => ({ version: 4, config: wire() }), (c) => ({ version: 5, config: sent(c) })]);
    await s.ed.load();
    const node = s.ed.draft.nodes[0]!;
    s.ed.editNode(node.id, (n) => void (n.server = ""));
    expect(s.ed.dirty()).toBe(true);
    expect(s.ed.validation().tabs.nodes).toBe(1);
    expect(s.ed.invalid(node.id, "server")).toBe(false); // 未触碰、未保存前不打扰
    s.ed.editNode(node.id, (n) => void (n.server = "new.example.com"));
    await s.ed.save();
    expect(s.calls[1]).toMatchObject({ method: "PUT", path: "/config", body: { version: 4 } });
    expect(s.ed.version()).toBe(5);
    expect(s.ed.base()).toBe(5);
    expect(s.ed.dirty()).toBe(false);
    expect(s.notify).toHaveBeenCalledWith("Saved as version 5", "success");
    s.dispose();
  });

  it("shows every issue after a save attempt", async () => {
    const s = setup([() => ({ version: 1, config: wire() }), (c) => ({ version: 2, config: sent(c) })]);
    await s.ed.load();
    const node = s.ed.draft.nodes[0]!;
    s.ed.editNode(node.id, (n) => void (n.server = ""));
    expect(s.ed.invalid(node.id, "server")).toBe(false);
    await s.ed.save();
    expect(s.ed.invalid(node.id, "server")).toBe(true);
    expect(s.ed.shownIssues(node.id).map((i) => i.msg)).toEqual(["Enter a server address"]);
    expect(s.notify).toHaveBeenCalledWith("Saved as version 2 (1 issue remaining)", "success");
    s.dispose();
  });

  it("offers to load the latest or overwrite when the version moved", async () => {
    const remote = wire({ fallback: "REJECT" });
    const s = setup([
      () => ({ version: 4, config: wire() }),
      () => {
        throw new Conflict("version conflict");
      },
      () => ({ version: 7, config: remote }),
      (c) => ({ version: 8, config: sent(c) }),
    ]);
    await s.ed.load();
    s.ed.editRoot((d) => void (d.ipv6 = true));
    await s.ed.save();
    const banner = s.ed.banner();
    expect(banner).toMatchObject({ kind: "warn", key: "bn.conflict", p: { ver: 7, base: 4 } });
    expect(banner?.actions?.map((a) => a.key)).toEqual(["bn.loadLatest", "bn.keepOverwrite"]);
    banner?.actions?.[1]?.run(); // keep my changes and overwrite
    expect(s.ed.base()).toBe(7);
    expect(s.ed.banner()?.key).toBe("bn.rebased");
    expect(s.ed.dirty()).toBe(true);
    expect(s.ed.draft.ipv6).toBe(true);
    await s.ed.save();
    expect(s.calls[3]).toMatchObject({ method: "PUT", body: { version: 7 } });
    expect(s.ed.version()).toBe(8);
    s.dispose();
  });

  it("can load the latest server version after a conflict (asks before discarding edits)", async () => {
    const s = setup([
      () => ({ version: 4, config: wire() }),
      () => {
        throw new Conflict("conflict");
      },
      () => ({ version: 6, config: wire({ fallback: "REJECT" }) }),
    ]);
    await s.ed.load();
    s.ed.editRoot((d) => void (d.ipv6 = true));
    await s.ed.save();
    s.ed.banner()?.actions?.[0]?.run();
    await tick();
    expect(s.confirm.request()?.message).toBe("Discard your unsaved changes and load server version 6?");
    s.confirm.settle(true);
    await tick();
    expect(s.ed.version()).toBe(6);
    expect(s.ed.draft.fallback).toBe("REJECT");
    expect(s.ed.dirty()).toBe(false);
    expect(s.ed.banner()).toBeNull();
    s.dispose();
  });

  it("falls back to a plain retryable error when the version did not change", async () => {
    const s = setup([
      () => ({ version: 4, config: wire() }),
      () => {
        throw new Error("disk full");
      },
      () => ({ version: 4, config: wire() }),
    ]);
    await s.ed.load();
    s.ed.editRoot((d) => void (d.ipv6 = true));
    await s.ed.save();
    expect(s.ed.banner()).toMatchObject({ kind: "err", key: "bn.saveFailed", p: { msg: "disk full" } });
    expect(s.ed.banner()?.actions?.[0]?.key).toBe("bn.retry");
    s.dispose();
  });

  it("restores a local draft (keeping its base version) and can discard it", async () => {
    const s = setup([() => ({ version: 6, config: wire() }), () => ({ version: 6, config: wire() })]);
    s.store.set(DRAFT_KEY, JSON.stringify({ base: 3, config: wire({ ipv6: true }), at: Date.now() }));
    await s.ed.load();
    expect(s.ed.draft.ipv6).toBe(true);
    expect(s.ed.dirty()).toBe(true);
    expect(s.ed.base()).toBe(3);
    expect(s.ed.banner()).toMatchObject({ kind: "warn", key: "bn.restored", p: { base: 3, ver: 6 } });
    s.ed.banner()?.actions?.[0]?.run();
    await tick();
    s.confirm.settle(true);
    await tick();
    expect(s.ed.draft.ipv6).toBe(false);
    expect(s.store.has(DRAFT_KEY)).toBe(false);
    s.dispose();
  });

  it("drops a stored draft that equals the server version, and legacy stripped drafts", async () => {
    const a = setup([() => ({ version: 2, config: wire() })]);
    a.store.set(DRAFT_KEY, JSON.stringify({ base: 2, config: wire(), at: 1 }));
    await a.ed.load();
    expect(a.store.has(DRAFT_KEY)).toBe(false);
    expect(a.ed.banner()).toBeNull();
    a.dispose();
    const b = setup([() => ({ version: 2, config: wire() })]);
    b.store.set(DRAFT_KEY, JSON.stringify({ base: 2, config: wire({ ipv6: true }), at: 1, stripped: true }));
    await b.ed.load();
    expect(b.ed.dirty()).toBe(false);
    expect(b.store.has(DRAFT_KEY)).toBe(false);
    b.dispose();
  });

  it("persists edits to the legacy draft key (debounced) and removes it once clean", async () => {
    vi.useFakeTimers();
    const s = setup([() => ({ version: 2, config: wire() })]);
    await s.ed.load();
    s.ed.editRoot((d) => void (d.ipv6 = true));
    await vi.advanceTimersByTimeAsync(300);
    const saved = JSON.parse(s.store.get(DRAFT_KEY) ?? "null") as { base: number; config: WireConfig };
    expect(saved.base).toBe(2);
    expect(saved.config.ipv6).toBe(true);
    s.ed.editRoot((d) => void (d.ipv6 = false));
    await vi.advanceTimersByTimeAsync(300);
    expect(s.store.has(DRAFT_KEY)).toBe(false);
    s.dispose();
  });

  it("deletes the draft and unhooks page listeners when unmounted (sign-out)", async () => {
    const s = setup([() => ({ version: 2, config: wire() })]);
    await s.ed.load();
    s.ed.editRoot((d) => void (d.ipv6 = true));
    s.ed.persistNow();
    expect(s.store.has(DRAFT_KEY)).toBe(true);
    expect(s.win.count("beforeunload")).toBe(1);
    s.dispose();
    expect(s.store.has(DRAFT_KEY)).toBe(false);
    expect(s.win.count("beforeunload")).toBe(0);
    expect(s.win.count("pagehide")).toBe(0);
    expect(s.doc.count("visibilitychange")).toBe(0);
  });

  it("keeps the draft and warns when the page is reloaded with unsaved changes", async () => {
    const s = setup([() => ({ version: 2, config: wire() })]);
    await s.ed.load();
    s.ed.editRoot((d) => void (d.ipv6 = true));
    const e = { preventDefault: vi.fn(), returnValue: undefined as unknown };
    s.win.handlers.get("beforeunload")?.forEach((fn) => fn(e));
    expect(e.preventDefault).toHaveBeenCalled();
    expect(s.store.has(DRAFT_KEY)).toBe(true);
    s.dispose();
  });

  it("renames a node and updates every reference, reporting how many", async () => {
    const s = setup([() => ({ version: 1, config: wire() })]);
    await s.ed.load();
    const node = s.ed.draft.nodes[0]!;
    expect(s.ed.commitName("proxy", "nodes", node.id, " hongkong ")).toBe("hongkong");
    expect(s.ed.draft.groups[0]?.proxies).toEqual(["hongkong"]);
    expect(s.notify).toHaveBeenCalledWith("Updated 1 reference", "success");
    s.dispose();
  });

  it("refuses duplicate, reserved and empty names and restores the previous value", async () => {
    const s = setup([() => ({ version: 1, config: wire() })]);
    await s.ed.load();
    const node = s.ed.draft.nodes[0]!;
    expect(s.ed.commitName("proxy", "nodes", node.id, "auto")).toBe("hk");
    expect(s.notify).toHaveBeenLastCalledWith("The name “auto” is already in use", "error");
    expect(s.ed.commitName("proxy", "nodes", node.id, "direct")).toBe("hk");
    expect(s.notify).toHaveBeenLastCalledWith("“direct” is a reserved name", "error");
    expect(s.ed.commitName("proxy", "nodes", node.id, "  ")).toBe("hk");
    expect(s.ed.draft.nodes[0]?.name).toBe("hk");
    s.dispose();
  });

  it("asks before deleting a referenced item and clears the references", async () => {
    const s = setup([() => ({ version: 1, config: wire() })]);
    await s.ed.load();
    const group = s.ed.draft.groups[0]!;
    const pending = s.ed.removeItem("proxy", "groups", group.id, "group");
    await tick();
    expect(s.confirm.request()?.message).toContain("clear references to it in 1 rule");
    s.confirm.settle(true);
    await pending;
    expect(s.ed.draft.groups).toHaveLength(0);
    expect(s.ed.draft.rules[0]?.target).toBe("");
    s.dispose();
  });

  it("keeps the item when the deletion is cancelled; rules are deleted without asking", async () => {
    const s = setup([() => ({ version: 1, config: wire() })]);
    await s.ed.load();
    const node = s.ed.draft.nodes[0]!;
    const cancelled = s.ed.removeItem("proxy", "nodes", node.id, "node");
    await tick();
    s.confirm.settle(false);
    await cancelled;
    expect(s.ed.draft.nodes).toHaveLength(1);
    await s.ed.removeItem("rule", "rules", s.ed.draft.rules[0]!.id, "rule");
    expect(s.confirm.request()).toBeNull();
    expect(s.ed.draft.rules).toHaveLength(0);
    s.dispose();
  });

  it("reorders items, duplicates with a unique name, and respects boundaries", async () => {
    const s = setup([() => ({ version: 1, config: wire({ rules: [] }) })]);
    await s.ed.load();
    s.ed.addNode("socks5");
    s.ed.addNode("hysteria2");
    const [a, b, c] = s.ed.draft.nodes;
    expect(s.ed.draft.nodes.map((n) => n.name)).toEqual(["hk", "Node 1", "Node 2"]);
    s.ed.moveItem("nodes", c!.id, -1, "up");
    expect(s.ed.draft.nodes.map((n) => n.id)).toEqual([a!.id, c!.id, b!.id]);
    s.ed.moveItem("nodes", a!.id, -1, "up");
    expect(s.ed.draft.nodes[0]?.id).toBe(a!.id);
    s.ed.duplicate("nodes", a!.id);
    expect(s.ed.draft.nodes[1]?.name).toBe("hk copy");
    s.ed.duplicate("nodes", a!.id);
    expect(s.ed.draft.nodes[1]?.name).toBe("hk copy 2");
    expect(s.ed.draft.nodes[1]?.id).not.toBe(a!.id);
    expect(s.ed.expanded[s.ed.draft.nodes[1]!.id]).toBe(true);
    s.dispose();
  });

  it("drags a rule before or after another", async () => {
    const rules = [1, 2, 3].map((i) => ({ type: "DOMAIN", value: `r${i}.com`, target: "DIRECT" }));
    const s = setup([() => ({ version: 1, config: wire({ rules }) })]);
    await s.ed.load();
    const [r1, r2, r3] = s.ed.draft.rules;
    s.ed.dropRule(r1!.id, r3!.id, false);
    expect(s.ed.draft.rules.map((r) => r.value)).toEqual(["r2.com", "r3.com", "r1.com"]);
    s.ed.dropRule(r1!.id, r2!.id, true);
    expect(s.ed.draft.rules.map((r) => r.value)).toEqual(["r1.com", "r2.com", "r3.com"]);
    s.ed.dropRule(r2!.id, r2!.id, true);
    expect(s.ed.draft.rules).toHaveLength(3);
    s.dispose();
  });

  it("manages group members in order", async () => {
    const cfg = wire({
      nodes: ["a", "b", "c"].map((name) => ({ name, type: "socks5", server: "1.1.1.1", port: 1 })),
      groups: [{ name: "g", type: "fallback", proxies: [], url: "http://x.test", interval: 5 }],
      rules: [],
    });
    const s = setup([() => ({ version: 1, config: cfg })]);
    await s.ed.load();
    const g = s.ed.draft.groups[0]!;
    ["a", "b", "c"].forEach((n) => s.ed.addMember(g.id, n));
    s.ed.moveMember(g.id, 2, -1);
    expect(s.ed.draft.groups[0]?.proxies).toEqual(["a", "c", "b"]);
    s.ed.moveMember(g.id, 0, -1);
    expect(s.ed.draft.groups[0]?.proxies).toEqual(["a", "c", "b"]);
    s.ed.removeMember(g.id, 1);
    expect(s.ed.draft.groups[0]?.proxies).toEqual(["a", "b"]);
    s.dispose();
  });

  it("reverts to the saved version after confirmation", async () => {
    const s = setup([() => ({ version: 3, config: wire() })]);
    await s.ed.load();
    s.ed.editRoot((d) => void (d.ipv6 = true));
    const pending = s.ed.revert();
    await tick();
    expect(s.confirm.request()?.message).toBe("Discard all unsaved changes and return to saved version 3?");
    s.confirm.settle(true);
    await pending;
    expect(s.ed.draft.ipv6).toBe(false);
    expect(s.ed.dirty()).toBe(false);
    expect(s.notify).toHaveBeenCalledWith("Changes discarded", "success");
    s.dispose();
  });

  it("jumps to the first issue: switches tab, expands the card and locates the field", async () => {
    const s = setup([() => ({ version: 1, config: wire({ rules: [{ type: "DOMAIN", value: "", target: "DIRECT" }] }) })]);
    await s.ed.load();
    expect(s.ed.tab()).toBe("nodes");
    s.ed.jumpToIssue();
    expect(s.ed.tab()).toBe("rules");
    expect(s.ed.showAll()).toBe(true);
    expect(s.ed.invalid(s.ed.draft.rules[0]!.id, "value")).toBe(true);
    s.dispose();
  });

  it("re-translates validation messages when the language changes", async () => {
    const s = setup([() => ({ version: 1, config: wire({ nodes: [{ name: "n", type: "socks5", server: "", port: 1 }], groups: [], rules: [] }) })]);
    await s.ed.load();
    expect(s.ed.validation().list[0]?.msg).toBe("Enter a server address");
    s.setLang("zh");
    expect(s.ed.validation().list[0]?.msg).toBe("请填写服务器地址");
    s.dispose();
  });

  it("enforces the server-side item limits when adding", async () => {
    const nodes = Array.from({ length: 512 }, (_, i) => ({ name: `n${i}`, type: "socks5", server: "1.1.1.1", port: 1 }));
    const s = setup([() => ({ version: 1, config: wire({ nodes, groups: [], rules: [] }) })]);
    await s.ed.load();
    expect(s.ed.full("nodes")).toBe(true);
    s.ed.addNode("socks5");
    expect(s.ed.draft.nodes).toHaveLength(512);
    s.dispose();
  });
});
