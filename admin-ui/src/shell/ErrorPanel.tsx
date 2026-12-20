import { Show } from "solid-js";
import { TriangleAlert } from "lucide-solid";

export function ErrorPanel(props: { title: string; error?: unknown; action: string; onAction(): void; secondary?: { label: string; onAction(): void } }) {
  const detail = () => (props.error instanceof Error ? props.error.message : props.error ? String(props.error) : "");
  return (
    <div class="state error-state" role="alert">
      <TriangleAlert size={22} aria-hidden="true" />
      <strong>{props.title}</strong>
      <Show when={detail()}>
        <code class="mono detail">{detail()}</code>
      </Show>
      <div class="toolbar">
        <button type="button" class="primary" onClick={() => props.onAction()}>{props.action}</button>
        <Show when={props.secondary}>{(other) => <button type="button" onClick={() => other().onAction()}>{other().label}</button>}</Show>
      </div>
    </div>
  );
}

export function Spinner(props: { label: string }) {
  return (
    <div class="state" role="status" aria-label={props.label}>
      <span class="spin" aria-hidden="true" />
    </div>
  );
}
