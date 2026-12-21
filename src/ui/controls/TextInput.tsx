// A single-line text field: `nsh/base`'s `Input` in a well of the surface it sits on, as tall as a finger needs, with the
// keyboard, autofill and return key set by what the field holds.

import { Text, View } from "nsh";
import type { InputRef, JSX } from "nsh";
import { Input } from "nsh/base";
import { colors, FONT_SIZE, RADIUS, SPACE } from "../tokens";
import { inkOf, isMobile, LINE, touchMin, WELL, type Surface } from "./base";

/**
 * What the field holds: it picks the keyboard, the autofill, and turns capitalization and correction off where they do
 * harm. A `key` is a public key or a code: typed as it is (no capitals, corrections or autofill) and in a monospaced face.
 * A `search` is what narrows a list (the flow page's): typed as it is too, in the page's own face.
 */
export type TextKind = "text" | "email" | "url" | "password" | "key" | "search";

/** What return does: `next` moves on (the keyboard stays), `go` and `done` finish and close the keyboard. */
export type ReturnKey = "next" | "go" | "done" | "search";

export interface TextInputProps {
  value: string;
  onChange: (value: string) => void;
  /** What screen readers call it (the placeholder is not a name). */
  label: string;
  testID?: string;
  placeholder?: string;
  kind?: TextKind;
  surface?: Surface;
  /** Return was pressed (see `returnKey`). */
  onSubmit?: () => void;
  returnKey?: ReturnKey;
  /** Not editable (its text can still be selected and copied) and dimmed. */
  disabled?: boolean;
  /** Why the text is refused: shown under the field, and screen readers read it after the label. Marks the field's edge. */
  error?: string | null;
  /** What follows the text inside the field: a clear or reveal button, a scan button. */
  trailing?: JSX.Element;
  autoFocus?: boolean;
  maxLength?: number;
  /** For a field whose autofill is not the kind's (`"new-password"`). */
  autoComplete?: string;
  /** Layout the parent asks of it, on the field's well (`flex-1`, a margin). */
  class?: string;
  /** Keyboard focus: `ref.focus()`. */
  ref?: (node: InputRef) => void;
}

const KIND = {
  text: { keyboardType: undefined, autoComplete: undefined, autoCapitalize: "sentences", autoCorrect: true, masked: false, mono: false },
  email: { keyboardType: "email-address", autoComplete: "email", autoCapitalize: "none", autoCorrect: false, masked: false, mono: false },
  url: { keyboardType: "url", autoComplete: "url", autoCapitalize: "none", autoCorrect: false, masked: false, mono: false },
  password: { keyboardType: undefined, autoComplete: "current-password", autoCapitalize: "none", autoCorrect: false, masked: true, mono: false },
  key: { keyboardType: undefined, autoComplete: "off", autoCapitalize: "none", autoCorrect: false, masked: false, mono: true },
  search: { keyboardType: undefined, autoComplete: "off", autoCapitalize: "none", autoCorrect: false, masked: false, mono: false },
} as const;

export function TextInput(props: TextInputProps) {
  const surface = () => props.surface ?? "card";
  const kind = () => KIND[props.kind ?? "text"];
  const ink = () => inkOf(surface());
  const returnKey = () => props.returnKey ?? (props.onSubmit ? "go" : "done");
  const edge = () => (props.error ? "border-destructive" : `${LINE[surface()]} focus-within:border-ring`);
  return (
    <View class="gap-1 min-w-0">
      <View
        class={`flex-row items-center border ${WELL[surface()]} ${edge()} focus-within:ring-1 focus-within:ring-ring/50 ${props.disabled ? "opacity-60" : ""} ${props.class ?? ""}`}
        // The field itself is as tall as a finger needs: the wrapper's 1 point edge is on top of that, on both sides.
        style={{ minHeight: (isMobile() ? touchMin() : 36) + 2, borderRadius: RADIUS.control }}
      >
        <Input
          ref={props.ref}
          testID={props.testID}
          accessibilityLabel={props.label}
          accessibilityDescription={props.error ?? undefined}
          placeholder={props.placeholder}
          value={props.value}
          onChange={(e) => props.onChange(e.value)}
          onSubmit={() => props.onSubmit?.()}
          // `next` keeps the focus and the keyboard for the field the page moves to; the others close it.
          submitBehavior={returnKey() === "next" ? "submit" : "blurAndSubmit"}
          returnKeyType={returnKey()}
          keyboardType={kind().keyboardType}
          autoComplete={(props.autoComplete ?? kind().autoComplete) as never}
          autoCapitalize={kind().autoCapitalize}
          autoCorrect={kind().autoCorrect}
          masked={kind().masked}
          readonly={props.disabled}
          autoFocus={props.autoFocus}
          maxLength={props.maxLength}
          class={`flex-1 min-w-0 self-stretch ${kind().mono ? "font-mono" : ""}`}
          style={{
            color: ink().ink,
            placeholderColor: ink().placeholder,
            caretColor: colors().accent,
            fontSize: isMobile() ? FONT_SIZE.body : FONT_SIZE.caption,
            paddingLeft: SPACE.control,
            paddingRight: props.trailing ? 0 : SPACE.control,
          }}
        />
        {props.trailing}
      </View>
      <If when={props.error}>
        {(message) => (
          <Text role="alert" class="text-destructive" style={{ fontSize: FONT_SIZE.footnote, paddingLeft: SPACE.compact }}>
            {message()}
          </Text>
        )}
      </If>
    </View>
  );
}
