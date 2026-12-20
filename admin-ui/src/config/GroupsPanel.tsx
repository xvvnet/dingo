import { ArrowDown, ArrowUp, Plus, X } from "lucide-solid";
import { For, Index, Show, type JSX } from "solid-js";
import { DEFAULT_PROBE, GROUP_TYPES } from "./constants";
import { useEnv } from "./env";
import { ItemCard, NameField } from "./ItemCard";
import { optLabel, optPairs } from "./i18n";
import { toInt, trim } from "./model";
import type { EditGroup } from "./types";
import { Chip, Empty, IconButton, NumberField, RefSelect, SelectField, TextField, proxyChoices } from "./ui";

function GroupForm(props: { g: EditGroup }): JSX.Element {
  const { t, ed } = useEnv();
  const g = props.g;
  const id = g.id;
  const exists = (): Set<string> => new Set([...ed.draft.nodes, ...ed.draft.groups].map((x) => trim(x.name)));
  /* 已在组内的成员不再出现在候选里 */
  const choices = () => {
    const inGroup = new Set(g.proxies.map(trim));
    return proxyChoices(ed.draft, { nodes: t("tg.nodes"), groups: t("tg.groups"), builtin: t("tg.builtin") }, { except: trim(g.name) }).map((c) => ({
      label: c.label,
      items: c.items.filter((n) => !inGroup.has(n)),
    }));
  };
  return (
    <>
      <div class="cfg-grid">
        <NameField id={id} list="groups" kind="proxy" value={g.name} />
        <SelectField owner={id} field="type" label={t("f.type")} options={optPairs(t, GROUP_TYPES, "gt")} value={g.type} onChange={(v) => ed.editGroup(id, (x) => void (x.type = v))} />
        <TextField owner={id} field="url" label={t("g.url")} value={g.url} mono placeholder={DEFAULT_PROBE} onInput={(v) => ed.editGroup(id, (x) => void (x.url = v))} />
        <NumberField owner={id} field="interval" label={t("g.interval")} value={toInt(g.interval)} min={1} max={86400} placeholder="300" onInput={(v) => ed.editGroup(id, (x) => void (x.interval = v))} />
      </div>
      <div class="cfg-members">
        <div class="cfg-l cfg-members-title">{g.type === "fallback" ? t("g.membersOrder") : t("g.members")}</div>
        <Show when={g.proxies.length > 0}>
          <ul class="cfg-mem">
            <Index each={g.proxies}>
              {(m, i) => (
                <li>
                  <span class="n">{i + 1}</span>
                  <span class={`v${!exists().has(trim(m())) || trim(m()) === trim(g.name) ? " miss" : ""}`} title={m()}>
                    {m()}
                  </span>
                  <IconButton label={t("g.memberUp")} disabled={i === 0} k={id} a={`mu${i}`} onClick={() => ed.moveMember(id, i, -1)}>
                    <ArrowUp size={15} />
                  </IconButton>
                  <IconButton label={t("g.memberDown")} disabled={i === g.proxies.length - 1} k={id} a={`md${i}`} onClick={() => ed.moveMember(id, i, 1)}>
                    <ArrowDown size={15} />
                  </IconButton>
                  <IconButton label={t("g.memberRemove")} danger onClick={() => ed.removeMember(id, i)}>
                    <X size={15} />
                  </IconButton>
                </li>
              )}
            </Index>
          </ul>
        </Show>
        <RefSelect
          owner={id}
          field="proxies"
          value=""
          choices={choices()}
          placeholder={t("g.addMember")}
          ariaLabel={t("g.addMemberAria")}
          class="cfg-addmember"
          onChange={(v) => {
            if (v) ed.addMember(id, v);
          }}
        />
      </div>
    </>
  );
}

export function GroupsPanel(): JSX.Element {
  const { t, ed } = useEnv();
  return (
    <div>
      <div class="cfg-bar">
        <button type="button" class="cfg-btn sm tint" disabled={ed.full("groups")} title={ed.full("groups") ? t("limit.reached", { n: ed.draft.groups.length }) : undefined} onClick={() => ed.addGroup()}>
          <Plus size={14} />
          {t("groups.add")}
        </button>
      </div>
      <Show when={ed.draft.groups.length > 0} fallback={<Empty>{t("groups.empty")}</Empty>}>
        <ul class="cfg-list">
          <For each={ed.draft.groups}>
            {(g, i) => (
              <ItemCard
                id={g.id}
                list="groups"
                kind="proxy"
                label="group"
                index={i()}
                count={ed.draft.groups.length}
                name={trim(g.name)}
                chips={<Chip tone="accent">{optLabel(t, GROUP_TYPES, "gt", g.type)}</Chip>}
                sub={t("g.sub", { n: g.proxies.length })}
              >
                <GroupForm g={g} />
              </ItemCard>
            )}
          </For>
        </ul>
      </Show>
    </div>
  );
}
