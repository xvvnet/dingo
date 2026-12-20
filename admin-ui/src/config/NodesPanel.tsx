import { Plus } from "lucide-solid";
import { For, Show, type JSX } from "solid-js";
import { NODE_TYPES, isTlsType } from "./constants";
import { useEnv } from "./env";
import { ItemCard, NameField } from "./ItemCard";
import { optLabel, optPairs } from "./i18n";
import { toInt, trim } from "./model";
import type { EditNode } from "./types";
import { Chip, Empty, Field, NumberField, RefSelect, SecretField, SelectField, TextField, Toggle, proxyChoices } from "./ui";

function NodeForm(props: { n: EditNode }): JSX.Element {
  const { t, ed } = useEnv();
  const n = props.n;
  const id = n.id;
  const choices = () =>
    proxyChoices(ed.draft, { nodes: t("tg.nodes"), groups: t("tg.groups"), builtin: t("tg.builtin") }, { except: trim(n.name) });

  const changeType = (v: string): void => {
    ed.editNode(id, (x) => {
      x.type = v;
      if (!isTlsType(v)) {
        delete x.sni;
        delete x.skipCertVerify;
        if (x.port === 443) x.port = 1080;
      } else {
        delete x.username;
        delete x.dialerProxy;
        if (x.port === 1080) x.port = 443;
        if (x.udp === undefined) x.udp = true;
      }
    });
  };

  return (
    <div class="cfg-grid">
      <NameField id={id} list="nodes" kind="proxy" value={n.name} />
      <SelectField owner={id} field="type" label={t("f.type")} options={optPairs(t, NODE_TYPES, "nt")} value={n.type} onChange={changeType} />
      <TextField owner={id} field="server" label={t("f.server")} value={n.server} placeholder="example.com" mono onInput={(v) => ed.editNode(id, (x) => void (x.server = v))} />
      <NumberField owner={id} field="port" label={t("f.port")} value={toInt(n.port)} min={1} max={65535} placeholder="443" onInput={(v) => ed.editNode(id, (x) => void (x.port = v))} />
      <Show
        when={n.type === "socks5"}
        fallback={
          <>
            <SecretField owner={id} field="password" label={t("f.password")} value={n.password ?? ""} onInput={(v) => ed.editNode(id, (x) => void (x.password = v))} />
            <TextField
              owner={id}
              field="sni"
              label={t("f.sni")}
              value={n.sni ?? ""}
              placeholder={t("f.sniPh")}
              mono
              onInput={(v) => ed.editNode(id, (x) => void (x.sni = v))}
            />
          </>
        }
      >
        <TextField owner={id} field="username" label={t("f.username.opt")} value={n.username ?? ""} mono onInput={(v) => ed.editNode(id, (x) => void (x.username = v))} />
        <SecretField owner={id} field="password" label={t("f.password.opt")} value={n.password ?? ""} onInput={(v) => ed.editNode(id, (x) => void (x.password = v))} />
        <Field label={t("f.dialer")}>
          <RefSelect
            owner={id}
            field="dialerProxy"
            value={trim(n.dialerProxy)}
            choices={choices()}
            placeholder={t("f.none")}
            onChange={(v) => ed.editNode(id, (x) => void (x.dialerProxy = v))}
          />
        </Field>
      </Show>
      <div class="wide cfg-flags">
        <Toggle owner={id} field="udp" label={t("f.udp")} checked={n.udp === true} onChange={(v) => ed.editNode(id, (x) => void (x.udp = v))} />
        <Show when={isTlsType(n.type)}>
          <Toggle
            owner={id}
            field="skipCertVerify"
            label={t("f.skipCert")}
            checked={n.skipCertVerify === true}
            onChange={(v) => ed.editNode(id, (x) => void (x.skipCertVerify = v))}
          />
        </Show>
      </div>
    </div>
  );
}

function nodeSub(n: EditNode, via: (name: string) => string): string {
  let s = trim(n.server) ? trim(n.server) + (toInt(n.port) ? `:${toInt(n.port)}` : "") : "";
  if (n.type === "socks5" && trim(n.dialerProxy)) s += (s ? "  ·  " : "") + via(trim(n.dialerProxy));
  return s;
}

export function NodesPanel(): JSX.Element {
  const { t, ed } = useEnv();
  return (
    <div>
      <div class="cfg-bar">
        <For each={NODE_TYPES}>
          {(ty) => (
            <button
              type="button"
              class="cfg-btn sm tint"
              title={ed.full("nodes") ? t("limit.reached", { n: ed.draft.nodes.length }) : t("nodes.add", { type: t(`nt.${ty}`) })}
              disabled={ed.full("nodes")}
              onClick={() => ed.addNode(ty)}
            >
              <Plus size={14} />
              {t(`nt.${ty}`)}
            </button>
          )}
        </For>
      </div>
      <Show when={ed.draft.nodes.length > 0} fallback={<Empty>{t("nodes.empty")}</Empty>}>
        <ul class="cfg-list">
          <For each={ed.draft.nodes}>
            {(n, i) => (
              <ItemCard
                id={n.id}
                list="nodes"
                kind="proxy"
                label="node"
                index={i()}
                count={ed.draft.nodes.length}
                name={trim(n.name)}
                chips={<Chip>{optLabel(t, NODE_TYPES, "nt", n.type)}</Chip>}
                sub={nodeSub(n, (name) => t("via", { n: name }))}
              >
                <NodeForm n={n} />
              </ItemCard>
            )}
          </For>
        </ul>
      </Show>
    </div>
  );
}
