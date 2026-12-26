import { RefreshCw } from "lucide-solid";
import { For, Index, Show, type JSX } from "solid-js";
import { MAX_ROWS, STATUS_ORDER, clockText, deployModel, type DeviceStatus } from "./deploy";
import { useEnv } from "./env";
import type { DeployState } from "./publish";
import { Chip, Loading } from "./ui";
import type { Key } from "./i18n";
import { failureText } from "../failure";
import { DeviceIdentity } from "../devices";

const TONE: Record<DeviceStatus, "ok" | "bad" | "grey" | undefined> = {
  applied: "ok",
  pending: undefined,
  failed: "bad",
  offline: "grey",
  superseded: "grey",
  unknown: "grey",
};
const STATE_KEYS = new Set(["connected", "disconnected", "connecting", "disconnecting", "error"]);

/* 发布后的部署进度:每个目标用户的设备相对目标修订的状态 */
export function DeployProgress(props: { dep: DeployState }): JSX.Element {
  const { t, lang, pub, api, go } = useEnv();
  const model = () => (props.dep.devices ? deployModel(props.dep.targets, props.dep.devices) : null);
  const ago = (ms: number): string => t("dep.ago", { s: Math.max(0, Math.floor(((props.dep.at || Date.now()) - ms) / 1000)) });
  const pct = (n: number, total: number): string => (total ? `${((100 * n) / total).toFixed(1)}%` : "0%");

  return (
    <div class="cfg-pane panel cfg-dep">
      <div class="cfg-ph">
        <h3>{t("dep.title")}</h3>
        <Chip>{t("ver", { v: props.dep.version })}</Chip>
        <span class="cfg-sub">{props.dep.at ? t("dep.updated", { time: clockText(props.dep.at) }) : ""}</span>
        <button type="button" class="cfg-btn sm" onClick={() => pub.refreshDeploy()}>
          <RefreshCw size={13} />
          {t("dep.refresh")}
        </button>
      </div>

      <Show
        when={!props.dep.unsupported}
        fallback={
          <div class="cfg-note warn" role="status">
            {t("dep.unsupported")}
          </div>
        }
      >
        <Show when={props.dep.error}>
          <div class="cfg-note err">
            {t("dep.failedReq", { msg: props.dep.error === true ? t("dep.badData") : String(props.dep.error) })}
            {props.dep.devices ? ` ${t("dep.stale", { time: clockText(props.dep.at) })}` : ""}
          </div>
        </Show>
        <Show
          when={model()}
          fallback={
            <Show when={!props.dep.error}>
              <Loading>{t("dep.loading")}</Loading>
            </Show>
          }
        >
          {(m) => (
            <>
              <div
                class="cfg-bar2"
                role="progressbar"
                aria-label={t("dep.title")}
                aria-valuemin={0}
                aria-valuemax={m().total}
                aria-valuenow={m().counts.applied}
              >
                <i class="a" style={{ width: pct(m().counts.applied, m().total) }} />
                <i class="f" style={{ width: pct(m().counts.failed, m().total) }} />
                <i class="p" style={{ width: pct(m().counts.pending, m().total) }} />
              </div>
              <div class="cfg-dsum">
                <span class="m">{m().total ? t("dep.progress", { a: m().counts.applied, n: m().total }) : t("dep.progressNone")}</span>
                <For each={STATUS_ORDER.filter((s) => m().counts[s] > 0)}>
                  {(s) => (
                    <Chip tone={TONE[s]}>
                      {t(`dep.s.${s}`)} {m().counts[s]}
                    </Chip>
                  )}
                </For>
                <Show when={m().none > 0}>
                  <Chip tone="grey">{t("dep.noDevices", { n: m().none })}</Chip>
                </Show>
              </div>
              <Show when={m().legacy}>
                <div class="cfg-note warn" role="status">
                  {t("dep.legacy")}
                </div>
              </Show>
              <ul class="cfg-dl">
                <Index each={m().rows.slice(0, MAX_ROWS)}>
                  {(row) => (
                    <li>
                      <div class="cfg-du">
                        <span class="e" title={row().target.email}>
                          {row().target.email}
                        </span>
                        <Show when={row().target.revision !== null}>
                          <span class="r">{t("dep.target", { n: row().target.revision ?? 0 })}</span>
                        </Show>
                      </div>
                      <Show when={row().items.length === 0}>
                        <div class="cfg-dd">
                          <span>{t("dep.noDevice")}</span>
                        </div>
                      </Show>
                      <Index each={row().items}>
                        {(it) => {
                          const dot = (): string => (it().device.online === null ? t("dep.s.unknown") : t(it().device.online ? "dep.online" : "dep.offlineDot"));
                          return (
                            <div class="cfg-dd">
                              <span class={`cfg-od${it().device.online === true ? " on" : ""}`} title={it().device.online === null ? "" : dot()} role="img" aria-label={dot()} />
                              <Show when={it().device.deviceId} fallback={<span>{t("dep.deviceNone")}</span>}>
                                <DeviceIdentity api={api} lang={lang} email={row().target.email} deviceId={it().device.deviceId} go={go} />
                              </Show>
                              <Chip tone={TONE[it().status]}>{t(`dep.s.${it().status}`)}</Chip>
                              <Show when={it().status === "failed" && it().device.failure}>
                                <span>{failureText(it().device.failure, lang())}</span>
                              </Show>
                              <Show when={STATE_KEYS.has(it().device.state)}>
                                <span>{t(`dep.st.${it().device.state}` as Key)}</span>
                              </Show>
                              <span class="sp" />
                              <span>{it().device.revision !== null ? t("dep.rev", { n: it().device.revision ?? 0 }) : t("dep.revNone")}</span>
                              <span>{it().device.lastSeenAt ? t("dep.seen", { ago: ago(it().device.lastSeenAt) }) : t("dep.never")}</span>
                            </div>
                          );
                        }}
                      </Index>
                    </li>
                  )}
                </Index>
              </ul>
              <Show when={m().rows.length > MAX_ROWS}>
                <div class="cfg-sub cfg-more">{t("dep.more", { n: m().rows.length - MAX_ROWS })}</div>
              </Show>
            </>
          )}
        </Show>
      </Show>
    </div>
  );
}
