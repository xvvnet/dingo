// Small building blocks of the Settings page and the update notice, on the controls: a card of rows on the glass, and the
// compact button its rows carry. The rows themselves are the controls' `Row`.

import type { JSX } from "nsh";
import { Button } from "./ui/controls/Button";
import { Card } from "./ui/controls/Card";
import type { Surface } from "./ui/controls/base";

/** One rounded glass card of rows, which divide themselves with hairlines. */
export function Group(props: { children: JSX.Element; testID?: string }) {
  return (
    <Card testID={props.testID} surface="glass">
      {props.children}
    </Card>
  );
}

/** A compact button of a row or a notice: `accent` is the ember one, the others are neutral capsules on the glass. */
export function Pill(props: {
  label: string;
  onPress: () => void;
  testID: string;
  disabled?: boolean;
  busy?: boolean;
  accent?: boolean;
  accessibilityLabel?: string;
  /** What it sits on (default `glass`). */
  surface?: Surface;
}) {
  return (
    <Button
      testID={props.testID}
      label={props.label}
      accessibilityLabel={props.accessibilityLabel}
      onPress={props.onPress}
      disabled={props.disabled}
      loading={props.busy}
      variant={props.accent ? "primary" : "secondary"}
      size="compact"
      surface={props.surface ?? "glass"}
      class="shrink-0"
    />
  );
}
