import { Plus } from "lucide-solid";
import { For, Show, type JSX } from "solid-js";
import { DEFAULT_PORT, NODE_TYPES, SS_CIPHERS, SS_KEY_BYTES, hasDialer, hasSkipCert, hasUdp, hasUsername, isTlsType } from "./constants";
import { useEnv } from "./env";
import { ItemCard, NameField } from "./ItemCard";
import { optLabel, optPairs } from "./i18n";
import { retypeNode, toInt, trim } from "./model";
import type { EditNode } from "./types";
import { Chip, Empty, Field, NumberField, RefSelect, SecretField, SelectField, TextField, Toggle, proxyChoices } from "./ui";

function NodeForm(props: { n: EditNode }): JSX.Element {
  const { t, ed } = useEnv();
  const n = props.n;
  const id = n.id;
  const choices = () =>
    proxyChoices(ed.draft, { nodes: t("tg.nodes"), groups: t("tg.groups"), builtin: t("tg.builtin") }, { except: trim(n.name) });
  const cipherOptions = (): Array<readonly [string, string]> => {
    const list = SS_CIPHERS.map((c) => [c, c] as const);
    return n.cipher ? list : [["", t("f.cipher.choose")] as const, ...list];
  };

  const changeType = (v: string): void => ed.editNode(id, (x) => retypeNode(x, v));
  const setPassword = (v: string): void => ed.editNode(id, (x) => void (x.password = v));
  const setUsername = (v: string): void => ed.editNode(id, (x) => void (x.username = v));

  return (
    <div class="cfg-grid">
      <NameField id={id} list="nodes" kind="proxy" value={n.name} />
      <SelectField owner={id} field="type" label={t("f.type")} options={optPairs(t, NODE_TYPES, "nt")} value={n.type} onChange={changeType} />
      <TextField owner={id} field="server" label={t("f.server")} value={n.server} placeholder="example.com" mono onInput={(v) => ed.editNode(id, (x) => void (x.server = v))} />
      <NumberField owner={id} field="port" label={t("f.port")} value={toInt(n.port)} min={1} max={65535} placeholder={String(DEFAULT_PORT[n.type] ?? 443)} onInput={(v) => ed.editNode(id, (x) => void (x.port = v))} />
      <Show when={n.type === "ss"}>
        <SelectField
          owner={id}
          field="cipher"
          label={t("f.cipher")}
          options={cipherOptions()}
          value={n.cipher ?? ""}
          onChange={(v) => ed.editNode(id, (x) => void (x.cipher = v))}
        />
        <SecretField
          owner={id}
          field="password"
          label={t("f.ss.password")}
          hint={SS_KEY_BYTES[n.cipher ?? ""] !== undefined ? t("f.ss.hint") : undefined}
          value={n.password ?? ""}
          onInput={setPassword}
        />
      </Show>
      <Show when={hasUsername(n.type)}>
        <TextField owner={id} field="username" label={t("f.username.opt")} value={n.username ?? ""} mono onInput={setUsername} />
        <SecretField owner={id} field="password" label={t("f.password.opt")} value={n.password ?? ""} onInput={setPassword} />
      </Show>
      <Show when={isTlsType(n.type)}>
        <SecretField owner={id} field="password" label={t("f.password")} value={n.password ?? ""} onInput={setPassword} />
        <TextField
          owner={id}
          field="sni"
          label={t("f.sni")}
          value={n.sni ?? ""}
          placeholder={t("f.sniPh")}
          mono
          onInput={(v) => ed.editNode(id, (x) => void (x.sni = v))}
        />
      </Show>
      <Show when={hasDialer(n.type)}>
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
      <Show when={hasUdp(n.type) || hasSkipCert(n.type)}>
        <div class="wide cfg-flags">
          <Show when={hasUdp(n.type)}>
            <Toggle owner={id} field="udp" label={t("f.udp")} checked={n.udp === true} onChange={(v) => ed.editNode(id, (x) => void (x.udp = v))} />
          </Show>
          <Show when={hasSkipCert(n.type)}>
            <Toggle
              owner={id}
              field="skipCertVerify"
              label={t("f.skipCert")}
              checked={n.skipCertVerify === true}
              onChange={(v) => ed.editNode(id, (x) => void (x.skipCertVerify = v))}
            />
          </Show>
        </div>
      </Show>
    </div>
  );
}

function nodeSub(n: EditNode, via: (name: string) => string): string {
  let s = trim(n.server) ? trim(n.server) + (toInt(n.port) ? `:${toInt(n.port)}` : "") : "";
  if (hasDialer(n.type) && trim(n.dialerProxy)) s += (s ? "  ·  " : "") + via(trim(n.dialerProxy));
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
