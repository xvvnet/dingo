import { For, Show, type Accessor } from "solid-js";
import { RefreshCw } from "lucide-solid";
import type { Language } from "../../shared";
import { t, type MsgKey } from "../i18n";
import { failureText, type ConfigFailure } from "../../failure";
import {
  APPLY_STATUS_TONE,
  FLOW_STATUS_TONE,
  isApplyStatus,
  isFlowStatus,
  type ApplyStatus,
  type BadgeTone,
  type FlowStatus,
} from "../types";

export function Spinner() {
  return <span class="tr-spin" aria-hidden="true" />;
}

export function Tag(props: { text: string; title?: string }) {
  return (
    <span class="tr-tag" title={props.title}>
      {props.text}
    </span>
  );
}

export function Pill(props: { tone: BadgeTone; text: string; title?: string; xsDot?: boolean }) {
  return (
    <span
      class="tr-badge"
      classList={{
        "tr-badge-ok": props.tone === "ok",
        "tr-badge-info": props.tone === "info",
        "tr-badge-warn": props.tone === "warn",
        "tr-badge-bad": props.tone === "bad",
        "tr-badge-active": props.tone === "active",
        "tr-badge-timeout": props.tone === "timeout",
        "tr-badge-block": props.tone === "block",
        "tr-badge-xsd": Boolean(props.xsDot),
      }}
      title={props.title || props.text}
    >
      <i aria-hidden="true" />
      <span class="tr-badge-tx">{props.text}</span>
    </span>
  );
}

export function FlowStatusBadge(props: { status: FlowStatus | string; lang: Accessor<Language>; xsDot?: boolean }) {
  const valid = (): FlowStatus | null => (isFlowStatus(props.status) ? props.status : null);
  return (
    <Show when={valid()} fallback={<span class="tr-na">—</span>}>
      {(st) => (
        <Pill
          tone={FLOW_STATUS_TONE[st()]}
          text={t(props.lang(), `fs.${st()}` as MsgKey)}
          xsDot={props.xsDot}
        />
      )}
    </Show>
  );
}

export function ApplyBadge(props: { apply: ApplyStatus | string; failure?: ConfigFailure; lang: Accessor<Language>; xsDot?: boolean }) {
  const detail = () => (props.apply === "failed" ? failureText(props.failure, props.lang()) : "");
  const valid = (): ApplyStatus | null => (isApplyStatus(props.apply) ? props.apply : null);
  return (
    <Show when={valid()} fallback={<span class="tr-na">—</span>}>
      {(ap) => (
        <Pill
          tone={APPLY_STATUS_TONE[ap()]}
          text={[t(props.lang(), `ap.${ap()}` as MsgKey), detail()].filter(Boolean).join(" · ")}
          xsDot={props.xsDot}
        />
      )}
    </Show>
  );
}

export function OnlineBadge(props: { online: boolean; lang: Accessor<Language>; xsDot?: boolean }) {
  return (
    <Pill
      tone={props.online ? "ok" : ""}
      text={t(props.lang(), props.online ? "us.online" : "us.offline")}
      xsDot={props.xsDot}
    />
  );
}

/** `route` is in display order (group → node); see `displayRoute`. */
export function RouteView(props: { route: readonly string[] }) {
  return (
    <Show when={props.route.length > 0} fallback={<span class="tr-na">—</span>}>
      <span class="tr-route" title={props.route.join(" → ")}>
        <For each={props.route}>
          {(part, idx) => (
            <>
              <Show when={idx() > 0}>
                <span class="tr-route-sep" aria-hidden="true">
                  ›
                </span>
              </Show>
              <span classList={{ "tr-route-last": idx() === props.route.length - 1 }}>{part}</span>
            </>
          )}
        </For>
      </span>
    </Show>
  );
}

export function ErrorState(props: {
  message: string;
  lang: Accessor<Language>;
  onRetry?: () => void;
}) {
  return (
    <div class="tr-state error" role="alert">
      <span>{props.message}</span>
      <Show when={props.onRetry}>
        {(retry) => (
          <button type="button" class="tr-btn" onClick={() => retry()()}>
            <RefreshCw size={13} aria-hidden="true" />
            <span>{t(props.lang(), "retry")}</span>
          </button>
        )}
      </Show>
    </div>
  );
}
