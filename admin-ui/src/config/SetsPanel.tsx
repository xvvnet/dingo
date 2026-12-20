import { Plus } from "lucide-solid";
import { For, Show, type JSX } from "solid-js";
import { BEHAVIORS, FORMATS, MRS_BEHAVIORS, SET_TYPES } from "./constants";
import { useEnv } from "./env";
import { ItemCard, NameField } from "./ItemCard";
import { optLabel, optPairs } from "./i18n";
import { toInt, trim } from "./model";
import { setRefs } from "./refs";
import type { EditRuleSet } from "./types";
import { Chip, Empty, Field, NumberField, SelectField, TextField } from "./ui";

const urlHint = (format: string | undefined): string => (format === "mrs" ? "https://example.com/rules.mrs" : "https://example.com/rules.yaml");

const payloadHint = (behavior: string): string =>
  behavior === "domain" ? "+.example.com\nwww.example.org" : behavior === "ipcidr" ? "10.0.0.0/8\nfd00::/8" : "DOMAIN-SUFFIX,example.com\nIP-CIDR,10.0.0.0/8,no-resolve\nIP-ASN,13335,no-resolve";

/* 内联内容:一行一条。文本框只在创建时取一次初值(之后以用户输入为准),
 * 输入时才整理成数组,所以输入过程中的空行、行尾空格不会被吞掉。 */
function PayloadField(props: { s: EditRuleSet }): JSX.Element {
  const { t, ed } = useEnv();
  const id = props.s.id;
  return (
    <Field label={t("s.payload")} wide>
      <textarea
        ref={(el) => {
          el.value = (props.s.payload ?? []).join("\n");
        }}
        class="cfg-ta cfg-mono"
        rows={6}
        spellcheck={false}
        autocomplete="off"
        autocapitalize="off"
        placeholder={payloadHint(props.s.behavior)}
        data-k={id}
        data-f="payload"
        aria-invalid={ed.invalid(id, "payload") ? "true" : undefined}
        onInput={(e) => {
          const lines = e.currentTarget.value.split("\n").map(trim).filter(Boolean);
          ed.editSet(id, (x) => void (x.payload = lines));
        }}
        onBlur={() => ed.markTouched(id, "payload")}
      />
      <span class="cfg-h">{t("s.count", { n: props.s.payload?.length ?? 0 })}</span>
    </Field>
  );
}

function SetForm(props: { s: EditRuleSet }): JSX.Element {
  const { t, ed, notify } = useEnv();
  const s = props.s;
  const id = s.id;

  const changeBehavior = (v: string): void => {
    let reset = false;
    ed.editSet(id, (x) => {
      x.behavior = v;
      /* 联动:MRS 不支持经典,切到经典时格式退回 YAML */
      if (x.type === "http" && x.format === "mrs" && !MRS_BEHAVIORS.has(v)) {
        x.format = "yaml";
        reset = true;
      }
    });
    if (reset) notify(t("s.mrsReset"), "error");
  };
  const changeType = (v: string): void =>
    ed.editSet(id, (x) => {
      x.type = v;
      if (v === "http") {
        delete x.payload;
        x.url = x.url || "";
        x.interval = x.interval || 86_400;
        x.format = x.format || "yaml";
      } else {
        delete x.url;
        delete x.interval;
        delete x.format;
        x.payload = [];
      }
    });
  const changeFormat = (v: string): void => {
    /* 非法组合:拒绝,下拉框会自动回到原值 */
    if (v === "mrs" && !MRS_BEHAVIORS.has(s.behavior)) {
      notify(t("s.mrsReject"), "error");
      return;
    }
    ed.editSet(id, (x) => void (x.format = v));
  };

  return (
    <div class="cfg-grid">
      <NameField id={id} list="ruleSets" kind="set" value={s.name} />
      <SelectField owner={id} field="behavior" label={t("s.behavior")} options={optPairs(t, BEHAVIORS, "bh")} value={s.behavior} onChange={changeBehavior} />
      <SelectField owner={id} field="type" label={t("s.source")} options={optPairs(t, SET_TYPES, "st")} value={s.type} onChange={changeType} />
      <Show when={s.type === "http"} fallback={<PayloadField s={s} />}>
        <TextField owner={id} field="url" label={t("s.url")} value={s.url ?? ""} mono wide placeholder={urlHint(s.format)} onInput={(v) => ed.editSet(id, (x) => void (x.url = v))} />
        <NumberField owner={id} field="interval" label={t("s.interval")} value={toInt(s.interval)} min={1} placeholder="86400" onInput={(v) => ed.editSet(id, (x) => void (x.interval = v))} />
        <SelectField owner={id} field="format" label={t("s.format")} options={optPairs(t, FORMATS, "fm")} value={s.format ?? "yaml"} onChange={changeFormat} />
      </Show>
    </div>
  );
}

export function SetsPanel(): JSX.Element {
  const { t, ed } = useEnv();
  const sub = (s: EditRuleSet): string => {
    const used = setRefs(ed.draft, trim(s.name)).rules;
    const base = s.type === "http" ? trim(s.url) : t("s.sub.count", { n: (s.payload ?? []).length });
    return base + (used ? `  ·  ${t("s.sub.used", { n: used })}` : "");
  };
  return (
    <div>
      <div class="cfg-bar">
        <button type="button" class="cfg-btn sm tint" disabled={ed.full("ruleSets")} title={ed.full("ruleSets") ? t("limit.reached", { n: ed.draft.ruleSets.length }) : undefined} onClick={() => ed.addSet()}>
          <Plus size={14} />
          {t("sets.add")}
        </button>
      </div>
      <Show when={ed.draft.ruleSets.length > 0} fallback={<Empty>{t("sets.empty")}</Empty>}>
        <ul class="cfg-list">
          <For each={ed.draft.ruleSets}>
            {(s, i) => (
              <ItemCard
                id={s.id}
                list="ruleSets"
                kind="set"
                label="set"
                index={i()}
                count={ed.draft.ruleSets.length}
                name={trim(s.name)}
                chips={
                  <>
                    <Chip>{optLabel(t, BEHAVIORS, "bh", s.behavior)}</Chip>
                    <Chip tone="grey">{s.type === "http" ? t("st.http") : t("st.inline")}</Chip>
                  </>
                }
                sub={sub(s)}
              >
                <SetForm s={s} />
              </ItemCard>
            )}
          </For>
        </ul>
      </Show>
    </div>
  );
}
