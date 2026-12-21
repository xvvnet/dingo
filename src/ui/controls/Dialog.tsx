// The desktop's confirmation dialog: `nsh/base`'s `Dialog` (a modal layer over the window) with Dingo's look and the
// rules every confirmation shares. NSH does the keyboard work natively: Tab goes round inside the dialog, Escape and a
// press on the backdrop ask it to close, and closing hands the focus back to the control that had it. This adds:
//   - the first control to take the focus is Cancel (it comes first in the dialog), so Return or Space pressed right
//     after the dialog opens, or held down through it, can never confirm what the user has not read;
//   - Escape and the backdrop cancel and send nothing, and are ignored while the confirmation is under way (`pending`);
//   - the confirm action does nothing while it is disabled or busy, so a double press sends once.
// Colors are the theme's semantic tokens (`bg-popover`, `text-muted-foreground`, `border-border`, ...), never a color of
// its own, so a theme layer restyles every confirmation at once. The label on both confirm fills (the ember and the red)
// is `text-primary-foreground`, the ink the theme makes to be read on them: white in the light, near black in the dark,
// where a fixed white on the lighter red is 2.8:1. The phone's confirmations are the system's own `AlertDialog` and do
// not come through here.

import { Text, View, type JSX } from "nsh";
import { Button, Dialog } from "nsh/base";
import { FONT_SIZE, LEADING, RADIUS, SPACE } from "../tokens";

/** One of the dialog's two buttons. */
export interface ConfirmAction {
  testID: string;
  /** What screen readers call the button, and the text on it unless `text` says otherwise. */
  label: string;
  /** The text on the button, when it is not the label. */
  text?: string;
  onPress: () => void;
  disabled?: boolean;
  busy?: boolean;
}

export interface ConfirmDialogProps {
  /** Finds the dialog in tests. */
  testID?: string;
  open: boolean;
  /** The question: the dialog's name for screen readers, and its first line. */
  title: string;
  /** The title's own test selector. */
  titleTestID?: string;
  /** What screen readers read after the title, when the body is not one string. */
  description?: string;
  /** `"sm"` is a short question (260 wide); `"md"` fits a service's address and fingerprint (340). */
  size?: "sm" | "md";
  /** The body between the title and the buttons. */
  children?: JSX.Element;
  /** Cancel: the left button, which Escape and a press outside the dialog also use. */
  cancel: ConfirmAction;
  /** The action the dialog asks about. `"danger"` for what signs the user out or is hard to undo. */
  confirm: ConfirmAction & { tone?: "primary" | "danger" };
  /** The action is in flight: Escape and the backdrop do not close the dialog meanwhile (its Cancel button still does). */
  pending?: boolean;
}

const BUTTON = "flex-1 h-8 rounded-lg items-center justify-center focus-visible:ring-2 focus-visible:ring-ring";

export function ConfirmDialog(props: ConfirmDialogProps) {
  const cancel = () => props.cancel.onPress();
  const confirm = () => {
    // A disabled or busy button is not pressed by the pointer, but a key repeat or a second press can still arrive.
    if (props.confirm.disabled || props.confirm.busy) return;
    props.confirm.onPress();
  };
  return (
    <>
      <Dialog
        testID={props.testID}
        open={props.open}
        animation="fade"
        role="alertdialog"
        accessibilityLabel={props.title}
        accessibilityDescription={props.description}
        closeOnEscape={!props.pending}
        closeOnBackdropPress={!props.pending}
        autoFocus
        onOpenChange={cancel}
        backdropClass="bg-black/30"
        backdropTestID={props.testID ? `${props.testID}-backdrop` : undefined}
        // The popup is the whole layer, only to center the card in it: presses fall through it to the backdrop.
        class="absolute inset-0 items-center justify-center"
        style={{ pointerEvents: "box-none" }}
      >
        <View
          class={`${props.size === "md" ? "w-[340px]" : "w-[260px]"} max-w-full border border-border bg-popover pt-5 pb-3.5 shadow-xl`}
          style={{ pointerEvents: "auto", gap: SPACE.control, borderRadius: RADIUS.control, paddingLeft: SPACE.card, paddingRight: SPACE.card }}
        >
          <Text
            testID={props.titleTestID}
            role="header"
            class="font-semibold text-center text-popover-foreground"
            style={{ fontSize: props.size === "md" ? FONT_SIZE.headline : FONT_SIZE.notice }}
          >
            {props.title}
          </Text>
          {props.children}
          <View class="flex-row gap-2 self-stretch">
            <Button
              testID={props.cancel.testID}
              accessibilityLabel={props.cancel.label}
              onPress={cancel}
              class={`${BUTTON} bg-secondary hover:bg-secondary/80`}
            >
              <Text style={{ fontSize: FONT_SIZE.caption }} class="text-secondary-foreground">{props.cancel.text ?? props.cancel.label}</Text>
            </Button>
            <Button
              testID={props.confirm.testID}
              accessibilityLabel={props.confirm.label}
              disabled={props.confirm.disabled || props.confirm.busy}
              busy={props.confirm.busy}
              onPress={confirm}
              class={`${BUTTON} hover:opacity-90 disabled:opacity-50 ${props.confirm.tone === "danger" ? "bg-destructive" : "bg-primary"}`}
            >
              <Text style={{ fontSize: FONT_SIZE.caption }} class="font-medium line-clamp-1 text-primary-foreground">
                {props.confirm.text ?? props.confirm.label}
              </Text>
            </Button>
          </View>
        </View>
      </Dialog>
    </>
  );
}

/** A paragraph of a dialog's body: `muted` for what explains, plain for what matters. */
export function DialogText(props: { testID?: string; tone?: "plain" | "muted" | "warn" | "bad"; role?: "alert"; children?: JSX.Element }) {
  const color = () => {
    switch (props.tone) {
      case "muted":
        return "text-muted-foreground";
      case "warn":
        return "text-primary";
      case "bad":
        return "text-destructive";
      default:
        return "text-popover-foreground";
    }
  };
  return (
    <Text testID={props.testID} role={props.role} class={`text-center ${color()}`} style={{ fontSize: FONT_SIZE.footnote, lineHeight: LEADING.help }}>
      {props.children}
    </Text>
  );
}
