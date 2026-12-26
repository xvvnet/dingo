import { For, Show, createEffect, createMemo, on, type Accessor } from "solid-js";
import type { AdminApi } from "../api/client";
import type { Language } from "../shared";
import { ago } from "../traffic/format";
import { deviceDirectory } from "./directory";
import { words } from "./words";

export interface DeviceSelectProps {
  api: AdminApi;
  lang: Accessor<Language>;
  active: Accessor<boolean>;
  /** The control is hidden until a user is chosen. */
  email: Accessor<string>;
  value: Accessor<string>;
  onChange: (deviceId: string) => void;
  class?: string;
}

/** A native select of one user's devices, named in plain text. The empty value means all devices. */
export function DeviceSelect(props: DeviceSelectProps) {
  const directory = createMemo(() => deviceDirectory(props.api));

  createEffect(on([props.email, props.active], ([email, active]) => {
    if (email && active) void directory().refresh();
  }));

  const devices = () => directory().list(props.email());
  const unknown = createMemo(() => {
    const value = props.value();
    return Boolean(value && !devices().some((d) => d.deviceId === value));
  });
  const text = (deviceId: string) => directory().label(props.email(), deviceId, props.lang()).text;

  return (
    <select
      class={props.class ?? "tr-sel"}
      aria-label={words(props.lang(), "device")}
      disabled={!props.email()}
      hidden={!props.email()}
      value={props.value()}
      onChange={(e) => props.onChange(e.currentTarget.value)}
    >
      <option value="">{words(props.lang(), "all")}</option>
      <For each={devices()}>
        {(d) => (
          <option value={d.deviceId} selected={d.deviceId === props.value()}>
            {text(d.deviceId)}
            {d.revoked
              ? words(props.lang(), "revoked")
              : d.lastSeenAt
                ? ` · ${ago(d.lastSeenAt, props.lang())}`
                : ""}
          </option>
        )}
      </For>
      <Show when={unknown()}>
        <option value={props.value()} selected>{text(props.value())}</option>
      </Show>
    </select>
  );
}
