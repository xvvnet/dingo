import { ArrowDown, ArrowUp, ChevronRight, Copy, Trash2 } from "lucide-solid";
import { Show, type JSX } from "solid-js";
import { useEnv } from "./env";
import type { ItemLabel } from "./editor";
import type { ListKey } from "./types";
import { IconButton, Messages } from "./ui";

/* 节点 / 代理组 / 规则组共用的可展开卡片:头部(名称、标签、摘要、问题点)+ 操作 + 展开后的表单。 */
export function ItemCard(props: {
  id: string;
  list: ListKey;
  kind: "proxy" | "set";
  label: ItemLabel;
  index: number;
  count: number;
  name: string;
  chips: JSX.Element;
  sub: string;
  children: JSX.Element;
}): JSX.Element {
  const { t, ed } = useEnv();
  const open = (): boolean => !!ed.expanded[props.id];
  return (
    <li class="cfg-card" data-k={props.id}>
      <div class="cfg-rh">
        <button
          type="button"
          class="cfg-rt"
          aria-expanded={open()}
          data-k={props.id}
          data-a="toggle"
          onClick={() => ed.toggleExpanded(props.id)}
        >
          <ChevronRight class="cfg-chev" size={15} strokeWidth={1.8} />
          <span class={`cfg-nm${props.name ? "" : " empty"}`}>{props.name || t("unnamed")}</span>
          {props.chips}
          <span class="cfg-sub">{props.sub}</span>
          <Show when={ed.hasIssues(props.id)}>
            <span class="cfg-bad" title={t("issues.dot")} role="img" aria-label={t("issues.dot")} />
          </Show>
        </button>
        <div class="cfg-ra">
          <IconButton label={t("act.up")} disabled={props.index === 0} k={props.id} a="up" onClick={() => ed.moveItem(props.list, props.id, -1, "up")}>
            <ArrowUp size={15} />
          </IconButton>
          <IconButton
            label={t("act.down")}
            disabled={props.index === props.count - 1}
            k={props.id}
            a="down"
            onClick={() => ed.moveItem(props.list, props.id, 1, "down")}
          >
            <ArrowDown size={15} />
          </IconButton>
          <IconButton label={t("act.copy")} disabled={ed.full(props.list)} onClick={() => ed.duplicate(props.list, props.id)}>
            <Copy size={15} />
          </IconButton>
          <IconButton label={t("act.del")} danger onClick={() => void ed.removeItem(props.kind, props.list, props.id, props.label)}>
            <Trash2 size={15} />
          </IconButton>
        </div>
      </div>
      <Show when={open()}>
        <div class="cfg-rb">{props.children}</div>
      </Show>
      <Messages id={props.id} class="cfg-rowmsgs" />
    </li>
  );
}

/* 名称输入:失焦/回车提交(级联更新引用),校验失败时回到原值 */
export function NameField(props: { id: string; list: "nodes" | "groups" | "ruleSets"; kind: "proxy" | "set"; value: string }): JSX.Element {
  const { t, ed } = useEnv();
  let input: HTMLInputElement | undefined;
  const commit = (): void => {
    if (!input) return;
    input.value = ed.commitName(props.kind, props.list, props.id, input.value);
  };
  return (
    <label class="cfg-f">
      <span class="cfg-l">{t("f.name")}</span>
      <input
        ref={input}
        type="text"
        class="cfg-in"
        value={props.value}
        placeholder={props.kind === "set" ? t("f.setNamePh") : t("f.namePh")}
        autocomplete="off"
        spellcheck={false}
        data-k={props.id}
        data-f="name"
        aria-invalid={ed.invalid(props.id, "name") ? "true" : undefined}
        onChange={commit}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            commit();
          }
        }}
        onBlur={() => ed.markTouched(props.id, "name")}
      />
    </label>
  );
}
