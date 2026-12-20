import { ArrowDown, ArrowUp, Copy, GripVertical, Plus, Trash2 } from "lucide-solid";
import { For, Show, createMemo, createSignal, type JSX } from "solid-js";
import { NO_RESOLVE_TYPES, RULE_TYPES, VALUE_PLACEHOLDER } from "./constants";
import { useEnv } from "./env";
import { str, trim } from "./model";
import type { EditRule } from "./types";
import { ROOT_ID } from "./types";
import { Chip, Empty, IconButton, Messages, RefSelect, Toggle, proxyChoices } from "./ui";

const ruleMatches = (r: EditRule, q: string): boolean => !q || [r.type, r.value, r.target].some((x) => str(x).toLowerCase().includes(q));

interface DragApi {
  dragging: () => string | null;
  hint: () => { id: string; before: boolean } | null;
  start: (id: string) => void;
  over: (id: string, before: boolean) => void;
  leave: (id: string) => void;
  end: () => void;
  drop: (id: string, before: boolean) => void;
}

function RuleRow(props: { r: EditRule; index: number; total: number; filtered: boolean; drag: DragApi }): JSX.Element {
  const { t, ed } = useEnv();
  const r = props.r;
  const id = r.id;
  const [armed, setArmed] = createSignal(false);
  const n = (): number => props.index + 1;
  const targets = () => proxyChoices(ed.draft, { nodes: t("tg.nodes"), groups: t("tg.groups"), builtin: t("tg.builtin") }, { builtin: true });
  const setChoices = () => [{ label: t("tg.sets"), items: ed.draft.ruleSets.map((s) => trim(s.name)).filter(Boolean) }];
  const half = (e: DragEvent): boolean => {
    const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
    return e.clientY < rect.top + rect.height / 2;
  };

  const changeType = (v: string): void => {
    ed.markTouched(id, "type");
    ed.editRule(id, (x) => {
      const wasSet = x.type === "RULE-SET";
      x.type = v;
      if ((v === "RULE-SET") !== wasSet) x.value = "";
      if (!NO_RESOLVE_TYPES.has(v)) delete x.noResolve;
    });
  };

  const hint = () => props.drag.hint();
  return (
    <li class="cfg-card" data-k={id}>
      <div
        class="cfg-rule"
        classList={{
          dragging: props.drag.dragging() === id,
          "drop-a": hint()?.id === id && hint()?.before === true,
          "drop-b": hint()?.id === id && hint()?.before === false,
        }}
        draggable={armed()}
        onDragStart={(e) => {
          if (!armed()) {
            e.preventDefault();
            return;
          }
          props.drag.start(id);
          try {
            e.dataTransfer!.effectAllowed = "move";
            e.dataTransfer!.setData("text/plain", String(props.index));
          } catch {
            /* ignore */
          }
        }}
        onDragEnd={() => {
          setArmed(false);
          props.drag.end();
        }}
        onDragOver={(e) => {
          if (!props.drag.dragging() || props.drag.dragging() === id) return;
          e.preventDefault();
          props.drag.over(id, half(e));
        }}
        onDragLeave={() => props.drag.leave(id)}
        onDrop={(e) => {
          if (!props.drag.dragging() || props.drag.dragging() === id) return;
          e.preventDefault();
          props.drag.drop(id, half(e));
        }}
      >
        <IconButton
          class="cfg-grip g"
          label={t("r.gripTitle")}
          disabled={props.filtered}
          k={id}
          a="grip"
          onClick={() => undefined}
          onPointerDown={() => {
            if (props.filtered) return;
            setArmed(true);
            const disarm = (): void => {
              setArmed(false);
            };
            window.addEventListener("pointerup", disarm, { once: true });
            window.addEventListener("pointercancel", disarm, { once: true });
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowUp") {
              e.preventDefault();
              ed.moveItem("rules", id, -1, "grip");
            } else if (e.key === "ArrowDown") {
              e.preventDefault();
              ed.moveItem("rules", id, 1, "grip");
            }
          }}
        >
          <GripVertical size={15} />
        </IconButton>
        <span class="cfg-idx i">{n()}</span>
        <select
          class="cfg-sel t"
          aria-label={t("r.type", { i: n() })}
          data-k={id}
          data-f="type"
          aria-invalid={ed.invalid(id, "type") ? "true" : undefined}
          onChange={(e) => changeType(e.currentTarget.value)}
        >
          <For each={RULE_TYPES}>
            {(ty) => (
              <option value={ty} selected={ty === r.type}>
                {`${t(`rt.${ty}`)} · ${ty}`}
              </option>
            )}
          </For>
        </select>
        <Show
          when={r.type === "RULE-SET"}
          fallback={
            <input
              type="text"
              class="cfg-in cfg-mono v"
              value={r.value}
              placeholder={VALUE_PLACEHOLDER[r.type] ?? ""}
              autocomplete="off"
              autocapitalize="off"
              spellcheck={false}
              aria-label={t("r.value", { i: n() })}
              data-k={id}
              data-f="value"
              aria-invalid={ed.invalid(id, "value") ? "true" : undefined}
              onInput={(e) => ed.editRule(id, (x) => void (x.value = e.currentTarget.value))}
              onBlur={() => ed.markTouched(id, "value")}
            />
          }
        >
          <RefSelect
            class="v"
            owner={id}
            field="value"
            value={trim(r.value)}
            choices={setChoices()}
            placeholder={t("r.pickSet")}
            ariaLabel={t("r.set", { i: n() })}
            onChange={(v) => ed.editRule(id, (x) => void (x.value = v))}
          />
        </Show>
        <RefSelect
          class="w"
          owner={id}
          field="target"
          value={trim(r.target)}
          choices={targets()}
          placeholder={t("r.pickTarget")}
          ariaLabel={t("r.target", { i: n() })}
          onChange={(v) => ed.editRule(id, (x) => void (x.target = v))}
        />
        <Show when={NO_RESOLVE_TYPES.has(r.type)} fallback={<span class="n" />}>
          <label class="cfg-nr n" title={t("r.noResolve")}>
            <input
              type="checkbox"
              checked={r.noResolve === true}
              onChange={(e) =>
                ed.editRule(id, (x) => {
                  if (e.currentTarget.checked) x.noResolve = true;
                  else delete x.noResolve;
                })
              }
            />
            no-resolve
          </label>
        </Show>
        <div class="cfg-ra a">
          <IconButton label={t("act.up")} disabled={props.filtered || props.index === 0} k={id} a="up" onClick={() => ed.moveItem("rules", id, -1, "up")}>
            <ArrowUp size={15} />
          </IconButton>
          <IconButton label={t("act.down")} disabled={props.filtered || props.index === props.total - 1} k={id} a="down" onClick={() => ed.moveItem("rules", id, 1, "down")}>
            <ArrowDown size={15} />
          </IconButton>
          <IconButton label={t("act.copy")} disabled={ed.full("rules")} onClick={() => ed.duplicate("rules", id)}>
            <Copy size={15} />
          </IconButton>
          <IconButton label={t("act.del")} danger onClick={() => void ed.removeItem("rule", "rules", id, "rule")}>
            <Trash2 size={15} />
          </IconButton>
        </div>
      </div>
      <Messages id={id} class="cfg-rowmsgs" />
    </li>
  );
}

export function RulesPanel(): JSX.Element {
  const { t, ed } = useEnv();
  const [dragId, setDragId] = createSignal<string | null>(null);
  const [hint, setHint] = createSignal<{ id: string; before: boolean } | null>(null);
  const q = (): string => ed.ruleFilter().trim().toLowerCase();
  /* 只用布尔值驱动列表,输入内容时行不会被重建(焦点保持) */
  const anyVisible = createMemo(() => ed.draft.rules.some((r) => ruleMatches(r, q())));

  const drag: DragApi = {
    dragging: dragId,
    hint,
    start: (id) => setDragId(id),
    over: (id, before) => {
      const h = hint();
      if (!h || h.id !== id || h.before !== before) setHint({ id, before });
    },
    leave: (id) => {
      if (hint()?.id === id) setHint(null);
    },
    end: () => {
      setDragId(null);
      setHint(null);
    },
    drop: (id, before) => {
      const from = dragId();
      setDragId(null);
      setHint(null);
      if (from) ed.dropRule(from, id, before);
    },
  };

  const targets = () => proxyChoices(ed.draft, { nodes: t("tg.nodes"), groups: t("tg.groups"), builtin: t("tg.builtin") }, { builtin: true });

  return (
    <div>
      <div class="cfg-bar">
        <button
          type="button"
          class="cfg-btn sm tint"
          disabled={ed.full("rules")}
          title={ed.full("rules") ? t("limit.reached", { n: ed.draft.rules.length }) : undefined}
          onClick={() => ed.addRule()}
        >
          <Plus size={14} />
          {t("rules.add")}
        </button>
        <span class="sp" />
        <Show when={ed.draft.rules.length > 0}>
          <input
            type="search"
            class="cfg-in cfg-search"
            placeholder={t("rules.filter")}
            aria-label={t("rules.filter")}
            autocomplete="off"
            value={ed.ruleFilter()}
            onInput={(e) => ed.setRuleFilter(e.currentTarget.value)}
          />
        </Show>
      </div>
      <Show when={ed.draft.rules.length > 0} fallback={<Empty>{t("rules.empty")}</Empty>}>
        <Show when={anyVisible()} fallback={<Empty>{t("rules.noMatch")}</Empty>}>
          <ul class="cfg-list">
            <For each={ed.draft.rules}>
              {(r, i) => (
                <Show when={ruleMatches(r, q())}>
                  <RuleRow r={r} index={i()} total={ed.draft.rules.length} filtered={!!q()} drag={drag} />
                </Show>
              )}
            </For>
          </ul>
        </Show>
      </Show>

      <div class="cfg-sec">{t("rules.fallback")}</div>
      <div class="cfg-card">
        <div class="cfg-rule fix">
          <span class="g" />
          <span class="cfg-idx i">∞</span>
          <span class="t">
            <Chip tone="accent">MATCH</Chip>
          </span>
          <span class="cfg-sub v">{t("rules.restTraffic")}</span>
          <RefSelect
            class="w"
            owner={ROOT_ID}
            field="fallback"
            value={trim(ed.draft.fallback)}
            choices={targets()}
            placeholder={t("r.pickTarget")}
            ariaLabel={t("rules.fallbackAria")}
            onChange={(v) => ed.editRoot((d) => void (d.fallback = v))}
          />
          <span class="n" />
          <span class="a" />
        </div>
        <Messages id={ROOT_ID} class="cfg-rowmsgs" />
      </div>
      <div class="cfg-card cfg-extra">
        <Toggle label="IPv6" checked={ed.draft.ipv6} onChange={(v) => ed.editRoot((d) => void (d.ipv6 = v))} />
      </div>
    </div>
  );
}
