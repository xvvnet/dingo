import { Show, type Accessor } from "solid-js";
import type { Language } from "../../shared";
import { groupOf, routeNote, type Row } from "../connLogic";
import { networkText, textOrDash } from "../format";
import { t } from "../i18n";

/** Stage and reason of a connection that did not succeed, as one line. */
export function failureLine(r: Row, lang: Language): string {
  const { stage, reason } = r.detail;
  const failed = r.status === "failed" || r.status === "timeout" || r.status === "blocked";
  if (!reason && !(failed && stage)) return "";
  return [stage && t(lang, `st.${stage}`), reason && t(lang, `re.${reason}`)].filter(Boolean).join(" · ");
}

/** The domain with TCP/UDP, application protocol, port and failure reason beneath it. */
export function DomainCell(props: { row: Row; lang: Accessor<Language> }) {
  const protocols = () =>
    [
      networkText(props.row.network),
      props.row.detail.appProtocol?.toUpperCase(),
      props.row.detail.port && `:${props.row.detail.port}`,
    ]
      .filter(Boolean)
      .join(" · ");
  return (
    <>
      <span class="tr-domain tr-mono">{props.row.domain || "—"}</span>
      <Show when={protocols()}>
        <span class="tr-meta">{protocols()}</span>
      </Show>
      <Show when={failureLine(props.row, props.lang())}>
        {(line) => (
          <span
            class="tr-reason"
            classList={{
              "tr-reason-timeout": props.row.status === "timeout",
              "tr-reason-block": props.row.status === "blocked",
            }}
          >
            {line()}
          </span>
        )}
      </Show>
    </>
  );
}

/** Marks a route that is planned, unresolved or missing unobserved hops. */
export function RouteNote(props: { row: Row; lang: Accessor<Language>; class: string }) {
  return (
    <Show when={routeNote(props.row)}>
      {(note) => <span class={props.class}>{t(props.lang(), note())}</span>}
    </Show>
  );
}

/** Rule, group, outbound, protocol and failure entries of an expanded row's `<dl>`. */
export function DiagnosticItems(props: { row: Row; lang: Accessor<Language> }) {
  const d = () => props.row.detail;
  const outboundKey = () =>
    d().routeState === "confirmed" ? "kv.outConfirmed" : d().routeState === "planned" ? "kv.outPlanned" : "kv.outbound";
  const outbound = () => {
    if (d().routeState === "unresolved") return t(props.lang(), "kv.unresolved");
    if (d().routeState === "planned" && !props.row.outbound) return t(props.lang(), "kv.unconfirmed");
    return textOrDash(props.row.outbound);
  };
  return (
    <>
      <dt>{t(props.lang(), "kv.rule")}</dt>
      <dd>{textOrDash(props.row.rule)}</dd>
      <dt>{t(props.lang(), "kv.group")}</dt>
      <dd>{textOrDash(groupOf(props.row))}</dd>
      <dt>{t(props.lang(), outboundKey())}</dt>
      <dd>{outbound()}</dd>
      <dt>{t(props.lang(), "kv.network")}</dt>
      <dd>{textOrDash(networkText(props.row.network))}</dd>
      <Show when={d().appProtocol}>
        <dt>{t(props.lang(), "kv.app")}</dt>
        <dd>{d().appProtocol!.toUpperCase()}</dd>
      </Show>
      <Show when={d().port}>
        <dt>{t(props.lang(), "kv.port")}</dt>
        <dd>{d().port}</dd>
      </Show>
      <Show when={d().proxyProtocol}>
        <dt>{t(props.lang(), "kv.proxy")}</dt>
        <dd>{d().proxyProtocol}</dd>
      </Show>
      <Show when={d().stage}>
        {(stage) => (
          <>
            <dt>{t(props.lang(), "kv.stage")}</dt>
            <dd>{t(props.lang(), `st.${stage()}`)}</dd>
          </>
        )}
      </Show>
      <Show when={d().reason}>
        {(reason) => (
          <>
            <dt>{t(props.lang(), "kv.reason")}</dt>
            <dd>{t(props.lang(), `re.${reason()}`)}</dd>
          </>
        )}
      </Show>
    </>
  );
}
