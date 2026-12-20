import { createSignal, onCleanup } from "solid-js";
import { copyText } from "../clipboard";
import { MASK_PASSWORD, SS_KEY_BYTES } from "./constants";
import type { Editor } from "./editor";
import { errorMessage } from "./editor";
import type { Translate } from "./i18n";
import { str } from "./model";
import type { PreviewResponse, WireConfig } from "./types";
import type { PageProps } from "../shared";

export type PreviewSource = "draft" | "saved";
export type Slot = { st: "loading" } | { st: "ready"; yaml: string } | { st: "error"; msg: string };

/* 隐藏态预览:把密码换成占位值后交给同一个服务端渲染,真实密码根本不会进入隐藏态内容;
 * 只有勾选「显示密码」才会用真实配置再请求一次,取消勾选立即丢弃。 */
export function maskedPayload(cfg: WireConfig): WireConfig {
  const nodes = cfg.nodes.map((node) => {
    if (!str(node.password)) return node;
    // SS 2022 requires a correctly sized key even during validation. The server
    // replaces this dummy value with the usual mask before rendering YAML.
    const bytes = node.type === "ss" ? SS_KEY_BYTES[node.cipher ?? ""] : undefined;
    const password = bytes ? btoa("\0".repeat(bytes)) : MASK_PASSWORD;
    return { ...node, password };
  });
  return { ...cfg, nodes };
}

export interface PreviewDeps {
  props: PageProps;
  t: Translate;
  ed: Editor;
}

export function createPreview({ props, t, ed }: PreviewDeps) {
  const [source, setSource] = createSignal<PreviewSource | null>(null);
  const [reveal, setReveal] = createSignal(false);
  const [masked, setMasked] = createSignal<Slot>({ st: "loading" });
  const [raw, setRaw] = createSignal<Slot | null>(null);
  let payload: WireConfig | null = null;
  let hasSecretValue = false;
  let seq = 0;
  let alive = true;
  onCleanup(() => {
    alive = false;
  });

  const [hasSecret, setHasSecret] = createSignal(false);

  async function fetchYaml(isRaw: boolean, mine: number): Promise<void> {
    if (!payload) return;
    const body = isRaw || !hasSecretValue ? payload : maskedPayload(payload);
    const slot: Slot = { st: "loading" };
    if (isRaw) setRaw(slot);
    else setMasked(slot);
    let next: Slot;
    try {
      const r = await props.api.request<PreviewResponse>("POST", "/config/preview", { config: body, maskSecrets: !isRaw });
      next = { st: "ready", yaml: typeof r.yaml === "string" ? r.yaml : "" };
    } catch (e) {
      next = { st: "error", msg: errorMessage(e, t("req.failed")) };
    }
    if (!alive || mine !== seq) return;
    if (isRaw) {
      if (raw() === slot) setRaw(next);
    } else if (masked() === slot) {
      setMasked(next);
    }
  }

  function open(src: PreviewSource): void {
    if (!ed.ready()) return;
    seq += 1;
    payload = src === "saved" ? ed.saved() : ed.serialized();
    hasSecretValue = payload.nodes.some((n) => !!str(n.password));
    setHasSecret(hasSecretValue);
    setReveal(false);
    setRaw(null);
    setMasked({ st: "loading" });
    setSource(src);
    void fetchYaml(false, seq);
  }

  function close(): void {
    seq += 1;
    payload = null;
    setSource(null);
    setRaw(null);
  }

  function toggleReveal(on: boolean): void {
    setReveal(on);
    if (on) void fetchYaml(true, seq);
    else setRaw(null);
  }

  /* 当前显示的内容:隐藏态下只会是隐藏后的 YAML */
  const current = (): Slot | null => (reveal() ? raw() : masked());
  const shown = (): string => {
    const c = current();
    return c && c.st === "ready" ? c.yaml : "";
  };

  async function copy(): Promise<void> {
    const text = shown();
    if (!text) return;
    const isMasked = hasSecret() && !reveal();
    const ok = await copyText(text).then(() => true, () => false);
    if (!alive) return;
    props.notify(ok ? (isMasked ? t("pv.copiedMasked") : t("pv.copied")) : t("pv.copyFailed"), ok ? "success" : "error");
  }

  return { source, reveal, hasSecret, masked, current, shown, open, close, toggleReveal, copy };
}

export type Previewer = ReturnType<typeof createPreview>;
