import { Eye, EyeOff } from "lucide-solid";
import { For, Show, createSignal, type JSX } from "solid-js";
import { useEnv } from "./env";
import { trim } from "./model";
import type { EditConfig } from "./types";

/* 表单与小控件。所有控件通过 data-k(对象 id)/ data-f(字段)/ data-a(动作)暴露定位信息,
 * 供「点击问题定位」「排序后恢复焦点」使用。 */

export function Spinner(): JSX.Element {
  return <span class="cfg-spin" aria-hidden="true" />;
}

export function Loading(props: { children: JSX.Element }): JSX.Element {
  return (
    <div class="cfg-load" role="status">
      <Spinner />
      {props.children}
    </div>
  );
}

export function Empty(props: { children: JSX.Element }): JSX.Element {
  return <div class="cfg-empty">{props.children}</div>;
}

export function Chip(props: { tone?: "accent" | "grey" | "ok" | "bad"; children: JSX.Element }): JSX.Element {
  return <span class={`cfg-chip${props.tone ? ` ${props.tone}` : ""}`}>{props.children}</span>;
}

export function IconButton(props: {
  label: string;
  onClick: () => void;
  disabled?: boolean;
  danger?: boolean;
  pressed?: boolean;
  k?: string;
  a?: string;
  class?: string;
  onKeyDown?: JSX.EventHandler<HTMLButtonElement, KeyboardEvent>;
  onPointerDown?: JSX.EventHandler<HTMLButtonElement, PointerEvent>;
  children: JSX.Element;
}): JSX.Element {
  return (
    <button
      type="button"
      class={`cfg-ib${props.danger ? " del" : ""}${props.class ? ` ${props.class}` : ""}`}
      title={props.label}
      aria-label={props.label}
      aria-pressed={props.pressed}
      disabled={props.disabled}
      data-k={props.k}
      data-a={props.a}
      onClick={() => props.onClick()}
      onKeyDown={props.onKeyDown}
      onPointerDown={props.onPointerDown}
    >
      {props.children}
    </button>
  );
}

/* 该对象当前应显示的校验信息 */
export function Messages(props: { id: string; class?: string }): JSX.Element {
  const { ed } = useEnv();
  return (
    <ul class={`cfg-msgs${props.class ? ` ${props.class}` : ""}`} aria-live="polite">
      <For each={ed.shownIssues(props.id)}>{(issue) => <li>{issue.msg}</li>}</For>
    </ul>
  );
}

export function Field(props: { label: string; hint?: string; wide?: boolean; children: JSX.Element }): JSX.Element {
  return (
    <label class={`cfg-f${props.wide ? " wide" : ""}`}>
      <span class="cfg-l">{props.label}</span>
      {props.children}
      <Show when={props.hint}>
        <span class="cfg-h">{props.hint}</span>
      </Show>
    </label>
  );
}

interface FieldBase {
  owner: string;
  field: string;
  label: string;
  hint?: string;
  wide?: boolean;
}

export function TextField(props: FieldBase & { value: string; onInput: (v: string) => void; placeholder?: string; mono?: boolean }): JSX.Element {
  const { ed } = useEnv();
  return (
    <Field label={props.label} hint={props.hint} wide={props.wide}>
      <input
        type="text"
        class={`cfg-in${props.mono ? " cfg-mono" : ""}`}
        value={props.value}
        placeholder={props.placeholder ?? ""}
        autocomplete="off"
        autocapitalize="off"
        spellcheck={false}
        data-k={props.owner}
        data-f={props.field}
        aria-invalid={ed.invalid(props.owner, props.field) ? "true" : undefined}
        onInput={(e) => props.onInput(e.currentTarget.value)}
        onBlur={() => ed.markTouched(props.owner, props.field)}
      />
    </Field>
  );
}

export function NumberField(props: FieldBase & { value: number; onInput: (v: number) => void; min?: number; max?: number; placeholder?: string }): JSX.Element {
  const { ed } = useEnv();
  return (
    <Field label={props.label} hint={props.hint} wide={props.wide}>
      <input
        type="number"
        class="cfg-in"
        value={props.value ? String(props.value) : ""}
        placeholder={props.placeholder ?? ""}
        inputmode="numeric"
        min={props.min}
        max={props.max}
        step="1"
        autocomplete="off"
        data-k={props.owner}
        data-f={props.field}
        aria-invalid={ed.invalid(props.owner, props.field) ? "true" : undefined}
        onInput={(e) => props.onInput(e.currentTarget.value === "" ? 0 : Number(e.currentTarget.value))}
        onBlur={() => ed.markTouched(props.owner, props.field)}
      />
    </Field>
  );
}

export function SecretField(props: FieldBase & { value: string; onInput: (v: string) => void; placeholder?: string }): JSX.Element {
  const { ed, t } = useEnv();
  const [shown, setShown] = createSignal(false);
  return (
    <Field label={props.label} hint={props.hint} wide={props.wide}>
      <div class="cfg-pw">
        <input
          type={shown() ? "text" : "password"}
          class="cfg-in cfg-mono"
          value={props.value}
          placeholder={props.placeholder ?? ""}
          autocomplete="new-password"
          autocapitalize="off"
          spellcheck={false}
          data-k={props.owner}
          data-f={props.field}
          aria-invalid={ed.invalid(props.owner, props.field) ? "true" : undefined}
          onInput={(e) => props.onInput(e.currentTarget.value)}
          onBlur={() => ed.markTouched(props.owner, props.field)}
        />
        <IconButton label={shown() ? t("pw.hide") : t("pw.show")} pressed={shown()} onClick={() => setShown(!shown())}>
          <Show when={shown()} fallback={<Eye size={15} />}>
            <EyeOff size={15} />
          </Show>
        </IconButton>
      </div>
    </Field>
  );
}

/* 把下拉框的显示值同步回状态(状态拒绝了某次修改时,界面也要回到原值) */
const resync = (el: HTMLSelectElement, value: () => string): void => {
  queueMicrotask(() => {
    if (el.value !== value()) el.value = value();
  });
};

export function SelectField(
  props: FieldBase & {
    options: ReadonlyArray<readonly [string, string]>;
    value: string;
    onChange: (v: string) => void;
  },
): JSX.Element {
  const { ed, t } = useEnv();
  const missing = (): boolean => props.value !== "" && !props.options.some(([v]) => v === props.value);
  return (
    <Field label={props.label} hint={props.hint} wide={props.wide}>
      <select
        class="cfg-sel"
        data-k={props.owner}
        data-f={props.field}
        aria-invalid={ed.invalid(props.owner, props.field) ? "true" : undefined}
        onChange={(e) => {
          const el = e.currentTarget;
          ed.markTouched(props.owner, props.field);
          props.onChange(el.value);
          resync(el, () => props.value);
        }}
        onBlur={() => ed.markTouched(props.owner, props.field)}
      >
        <For each={props.options}>
          {([v, label]) => (
            <option value={v} selected={v === props.value}>
              {label}
            </option>
          )}
        </For>
        <Show when={missing()}>
          <option value={props.value} selected>
            {props.value + t("missing")}
          </option>
        </Show>
      </select>
    </Field>
  );
}

export interface Choice {
  label: string;
  items: readonly string[];
}

/* 引用下拉:节点 / 代理组 / 内置 / 规则组。值不在候选里时显示「(不存在)」而不是悄悄清掉 */
export function RefSelect(props: {
  value: string;
  choices: readonly Choice[];
  placeholder: string;
  onChange: (v: string) => void;
  ariaLabel?: string;
  owner?: string;
  field?: string;
  class?: string;
  style?: JSX.CSSProperties;
}): JSX.Element {
  const { ed, t } = useEnv();
  const has = (): boolean => props.value === "" || props.choices.some((c) => c.items.includes(props.value));
  return (
    <select
      class={`cfg-sel${props.class ? ` ${props.class}` : ""}`}
      style={props.style}
      aria-label={props.ariaLabel}
      data-k={props.owner}
      data-f={props.field}
      aria-invalid={props.owner && props.field && ed.invalid(props.owner, props.field) ? "true" : undefined}
      onChange={(e) => {
        const el = e.currentTarget;
        if (props.owner && props.field) ed.markTouched(props.owner, props.field);
        props.onChange(el.value);
        resync(el, () => props.value);
      }}
      onBlur={() => {
        if (props.owner && props.field) ed.markTouched(props.owner, props.field);
      }}
    >
      <option value="" selected={props.value === ""}>
        {props.placeholder}
      </option>
      <For each={props.choices}>
        {(c) => (
          <Show when={c.items.length}>
            <optgroup label={c.label}>
              <For each={c.items}>
                {(name) => (
                  <option value={name} selected={name === props.value}>
                    {name}
                  </option>
                )}
              </For>
            </optgroup>
          </Show>
        )}
      </For>
      <Show when={!has()}>
        <option value={props.value} selected>
          {props.value + t("missing")}
        </option>
      </Show>
    </select>
  );
}

export function Toggle(props: { label: string; checked: boolean; onChange: (v: boolean) => void; owner?: string; field?: string }): JSX.Element {
  return (
    <label class="cfg-chk">
      <input
        type="checkbox"
        role="switch"
        checked={props.checked}
        data-k={props.owner}
        data-f={props.field}
        onChange={(e) => props.onChange(e.currentTarget.checked)}
      />
      <span>{props.label}</span>
    </label>
  );
}

/* 引用候选:节点 / 代理组 / 内置(DIRECT、REJECT) */
export function proxyChoices(
  draft: EditConfig,
  labels: { nodes: string; groups: string; builtin: string },
  o: { except?: string; builtin?: boolean },
): Choice[] {
  const names = (list: ReadonlyArray<{ name: string }>): string[] =>
    list.map((x) => trim(x.name)).filter((n) => n && n !== o.except);
  const out: Choice[] = [
    { label: labels.nodes, items: names(draft.nodes) },
    { label: labels.groups, items: names(draft.groups) },
  ];
  if (o.builtin) out.push({ label: labels.builtin, items: ["DIRECT", "REJECT"] });
  return out;
}
