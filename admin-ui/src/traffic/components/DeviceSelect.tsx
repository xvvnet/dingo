import { For, Show, createEffect, createMemo, createSignal, on, onCleanup, type Accessor } from "solid-js";
import type { AdminApi } from "../../api/client";
import type { Language } from "../../shared";
import { ago, qs, shortId } from "../format";
import { t } from "../i18n";
import { arr, type DeviceSummary, type DevicesResponse } from "../types";

export interface DeviceSelectProps {
  api: AdminApi;
  lang: Accessor<Language>;
  active: Accessor<boolean>;
  email: Accessor<string>;
  value: Accessor<string>;
  onChange: (deviceId: string) => void;
}

export function DeviceSelect(props: DeviceSelectProps) {
  const [devices, setDevices] = createSignal<DeviceSummary[]>([]);
  const [loading, setLoading] = createSignal(false);
  createEffect(on([props.email, props.active], ([email, active]) => {
    if (!email || !active) {
      setLoading(false);
      setDevices([]);
      return;
    }
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    setLoading(true);
    setDevices([]);
    props.api.get<DevicesResponse>("/devices" + qs({ email }), controller.signal)
      .then(response => {
        if (!controller.signal.aborted) setDevices(arr<DeviceSummary>(response.devices));
      })
      .catch(() => {
        // Keep the current device selectable even if the optional lookup fails.
        if (!controller.signal.aborted) setDevices([]);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
  }));

  const hasUnknownValue = createMemo(() => {
    const v = props.value();
    return Boolean(v && !devices().some((d) => d.deviceId === v));
  });

  return (
    <select
      class="tr-sel"
      aria-label={t(props.lang(), "f.device")}
      disabled={!props.email() || loading()}
      hidden={!props.email()}
      value={props.value()}
      onChange={(e) => props.onChange(e.currentTarget.value)}
    >
      <option value="">{t(props.lang(), "all.devices")}</option>
      <For each={devices()}>
        {(d) => (
          <option value={d.deviceId} selected={d.deviceId === props.value()}>
            {shortId(d.deviceId)}
            {d.revoked
              ? t(props.lang(), "sfx.revoked")
              : d.lastSeenAt
                ? ` · ${ago(d.lastSeenAt, props.lang())}`
                : ""}
          </option>
        )}
      </For>
      <Show when={hasUnknownValue()}>
        <option value={props.value()} selected>{shortId(props.value())}</option>
      </Show>
    </select>
  );
}
