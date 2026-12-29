import { Show, createSignal, onCleanup } from "solid-js";
import { Check, Copy } from "lucide-solid";
import type { AdminApi } from "../api/client";
import { copyText } from "../clipboard";
import type { Language, PageProps } from "../shared";
import { deviceDirectory } from "./directory";
import { words } from "./words";
import "./devices.css";

/** Opens the device's details on the Users page. */
export function openDevice(go: PageProps["go"], email: string, deviceId: string) {
  go("users", { email, deviceId });
}

export interface DeviceIdentityProps {
  api: AdminApi;
  lang: () => Language;
  email: string;
  deviceId: string;
  /** With `go`, the name is a button that opens the device's details. */
  go?: PageProps["go"];
  /** `data-k` for pages that restore focus after re-rendering. */
  focusKey?: string;
}

/** A device's name over its model and system. Never shows a full identifier: see `DeviceIdCopy`. */
export function DeviceIdentity(props: DeviceIdentityProps) {
  const label = () => deviceDirectory(props.api).label(props.email, props.deviceId, props.lang());
  return (
    <Show when={props.deviceId} fallback={<span>—</span>}>
      <span class="dev">
        <Show when={props.go} fallback={<span class="dev-name">{label().name}</span>}>
          {(go) => (
            <button
              type="button"
              class="dev-name dev-open"
              data-k={props.focusKey}
              aria-label={words(props.lang(), "open", { d: label().text })}
              // Rows around this button have their own click and key handling.
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") e.stopPropagation(); }}
              onClick={(e) => { e.stopPropagation(); openDevice(go(), props.email, props.deviceId); }}
            >
              {label().name}
            </button>
          )}
        </Show>
        <Show when={label().detail}>
          <span class="dev-detail">{label().detail}</span>
        </Show>
      </span>
    </Show>
  );
}

/** The full device ID with a copy button, for detail views only. */
export function DeviceIdCopy(props: { deviceId: string; lang: () => Language; focusKey?: string }) {
  const [copied, setCopied] = createSignal(false);
  let code!: HTMLElement;
  let timer: ReturnType<typeof setTimeout> | undefined;
  onCleanup(() => clearTimeout(timer));

  const copy = () => {
    copyText(props.deviceId).then(
      () => {
        setCopied(true);
        clearTimeout(timer);
        timer = setTimeout(() => setCopied(false), 1500);
      },
      // Leave the ID selected so it can be copied by hand.
      () => getSelection()?.selectAllChildren(code),
    );
  };

  return (
    <span class="dev-copy">
      <code ref={code}>{props.deviceId}</code>
      <button
        type="button"
        class="dev-copy-btn"
        data-k={props.focusKey}
        aria-label={words(props.lang(), copied() ? "copied" : "copy")}
        title={words(props.lang(), copied() ? "copied" : "copy")}
        onClick={copy}
      >
        <Show when={copied()} fallback={<Copy size={13} aria-hidden="true" />}>
          <Check size={13} aria-hidden="true" />
        </Show>
      </button>
      <span class="dev-vh" role="status">{copied() ? words(props.lang(), "copied") : ""}</span>
    </span>
  );
}
