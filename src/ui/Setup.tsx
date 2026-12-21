// The setup page: paste a setup link (or type an address and key), then confirm what it names.
// It is the whole window while no service is set up, and opens from login and settings to change it.

import { signal, Text, untracked, View, type InputRef, type Signal } from "nsh";
import { Button, Input } from "nsh/base";
import { t } from "nsh/i18n";
import { busy, dismissError, snapshot } from "../client";
import {
  askReset,
  cancelPending,
  clearProblem,
  confirmPending,
  dropLookup,
  displayUrl,
  fingerprint,
  offerFields,
  offerLink,
  setupLooking,
  setupPending,
  setupProblem,
} from "../setup";
import { ConfirmDialog, DialogText } from "./controls/Dialog";
import { DingoMark } from "./glyphs";
import { LanguagePicker } from "./LanguagePicker";

export const FIELD =
  "h-9 px-3 rounded-[9px] border border-white/10 bg-white/[0.07] text-[13px] text-white/90 placeholder:text-[rgba(235,235,245,0.45)] focus:border-[#FF5A36]/80 focus:ring-1 focus:ring-[#FF5A36]/50";
const PRIMARY =
  "h-9 rounded-[9px] bg-[#FF5A36] items-center justify-center shadow-sm hover:opacity-90 active:opacity-80 disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/50";
const LINK = "self-center px-2 py-1 rounded-md hover:bg-white/10 focus-visible:ring-2 focus-visible:ring-[#FF5A36]/50";
const MUTED = "text-[rgba(235,235,245,0.56)]";

/** The refusal or native's error, whichever is on screen. "Already in use" is news, not an error. */
function Notice(props: { inDialog?: boolean }) {
  const text = () => {
    const p = setupProblem();
    return p ? t(p) : snapshot().error;
  };
  return (
    <If when={text()}>
      {(message) => (
        <Text
          testID="setup-error"
          role="alert"
          accessibilityLiveRegion="assertive"
          class={`text-[12px] leading-4 text-center px-0.5 ${
            setupProblem() === "setup.same" ? (props.inDialog ? "text-muted-foreground" : MUTED) : props.inDialog ? "text-destructive" : "text-[#FF8A80]"
          }`}
        >
          {message()}
        </Text>
      )}
    </If>
  );
}

/** What the user entered: kept while the page is open, so cancelling a confirmation returns to it. */
interface Draft {
  manual: Signal<boolean>;
  link: Signal<string>;
  url: Signal<string>;
  key: Signal<string>;
}

export function Setup() {
  const draft: Draft = { manual: signal(false), link: signal(""), url: signal(""), key: signal("") };
  return (
    <View class="flex-1 justify-center px-8 pb-8">
      <Form draft={draft} />
      <Confirm />
    </View>
  );
}

function Form(props: { draft: Draft }) {
  const { manual, link, url, key } = props.draft;
  const configured = () => snapshot().configured;
  const edited = () => {
    dropLookup();
    clearProblem();
    dismissError();
  };
  const submit = () => {
    if (untracked(busy) || untracked(setupLooking)) return;
    if (untracked(manual)) void offerFields(untracked(url), untracked(key));
    else offerLink(untracked(link));
  };
  // The key field is shown only in the manual form: its ref is a field to focus only there.
  let keyInput: InputRef | null = null;
  // `next`: the field that follows (return moves the focus there and keeps it); without one, return submits.
  const input = (
    testID: string,
    label: string,
    placeholder: string,
    value: () => string,
    set: (v: string) => void,
    autoFocus = false,
    next?: () => InputRef | null,
    ref?: (r: InputRef) => void,
  ) => (
    <Input
      testID={testID}
      accessibilityLabel={label}
      placeholder={placeholder}
      value={value()}
      onChange={(e) => {
        set(e.value);
        edited();
      }}
      ref={ref}
      onSubmit={() => (next ? next()?.focus() : submit())}
      submitBehavior={next ? "submit" : "blurAndSubmit"}
      autoCapitalize="none"
      autoCorrect={false}
      autoFocus={autoFocus}
      readonly={busy() || setupLooking()}
      class={FIELD}
    />
  );

  return (
    <View class="gap-2">
      <View class="items-center gap-2.5 mb-3">
        <If when={!configured()}>
          <DingoMark size={48} />
        </If>
        <Text role="header" class="text-[17px] font-semibold text-center text-white/90">
          {configured() ? t("setup.changeTitle") : t("status.unconfigured")}
        </Text>
        <Text testID="setup-help" class={`text-[12px] leading-[18px] text-center ${MUTED}`}>
          {manual() ? t("setup.manualHelp") : t("setup.linkHelp")}
        </Text>
      </View>

      <If when={manual()} else={input("setup-link", t("setup.link"), "dingo://setup?url=…&key=…", link, (v) => link.set(v), true)}>
        <View class="gap-2">
          {input("setup-url", t("setup.url"), "https://dingo.example.com", url, (v) => url.set(v), true, () => keyInput)}
          {input("setup-key", t("setup.keyOptional"), t("setup.keyOptionalPlaceholder"), key, (v) => key.set(v), false, undefined, (r) => (keyInput = r))}
        </View>
      </If>
      <If when={!setupPending()}>
        <Notice />
      </If>
      <Button
        testID="setup-continue"
        accessibilityLabel={setupLooking() ? t("setup.looking") : t("setup.continue")}
        busy={setupLooking()}
        disabled={busy() || setupLooking()}
        onPress={submit}
        class={`mt-1.5 ${PRIMARY}`}
      >
        <Text class="text-[13px] font-medium text-white">{setupLooking() ? t("setup.looking") : t("setup.continue")}</Text>
      </Button>
      <Button
        testID="setup-mode"
        accessibilityLabel={manual() ? t("setup.useLink") : t("setup.useFields")}
        onPress={() => {
          manual.set(!untracked(manual));
          edited();
        }}
        class={LINK}
      >
        <Text class="text-[12px] text-white/70">{manual() ? t("setup.useLink") : t("setup.useFields")}</Text>
      </Button>
      <If when={snapshot().hasDefaultServer && snapshot().isCustomServer}>
        <Button testID="setup-reset" accessibilityLabel={t("service.useDefault")} disabled={busy()} onPress={askReset} class={LINK}>
          <Text class="text-[12px] text-white/70">{t("service.useDefault")}</Text>
        </Button>
      </If>
      <If when={!configured()}>
        <LanguagePicker />
      </If>
    </View>
  );
}

/** One labelled value of the service being confirmed. */
function Field(props: { label: string; value: string; testID: string; mono?: boolean }) {
  return (
    <View selectable class="gap-0.5 px-3 py-2">
      <Text class="text-[11px] text-muted-foreground">{props.label}</Text>
      <Text testID={props.testID} class={`text-[12.5px] text-popover-foreground ${props.mono ? "font-mono" : ""}`}>
        {props.value}
      </Text>
    </View>
  );
}

/** What the service on offer is, asked in a dialog over the form (which keeps what the user entered). */
function Confirm() {
  const p = () => setupPending();
  const target = () => {
    const x = p();
    return x?.kind === "set" ? x : null;
  };
  const signedIn = () => snapshot().account !== null;
  const title = () => (changed() ? t("setup.changedTitle") : target() ? t("setup.confirmTitle") : t("setup.resetTitle"));
  const action = () =>
    signedIn() ? t("setup.confirmSwitch") : changed() ? t("setup.confirmTrustNew") : target() ? t("setup.confirmUse") : t("setup.confirmReset");
  const body = () => (signedIn() ? t("setup.signOutNote") : target() ? t("setup.loginNote") : t("setup.resetNote"));
  // A key that replaces the one pinned for this very address, or that only the address itself vouches for, is
  // never accepted by a plain "Use service": the button says so and the page explains.
  const changed = () => target()?.changed === true;
  const found = () => target()?.found === true;
  const warning = () => (changed() ? t("setup.keyChanged") : found() ? t("setup.keyFound") : null);

  return (
    <ConfirmDialog
      testID="setup-confirm-dialog"
      open={p() !== null}
      title={title()}
      titleTestID="setup-confirm-title"
      size="md"
      pending={busy()}
      cancel={{ testID: "setup-cancel", label: t("settings.cancel"), onPress: cancelPending }}
      confirm={{
        testID: "setup-confirm",
        label: action(),
        tone: signedIn() || changed() ? "danger" : "primary",
        busy: busy(),
        onPress: () => void confirmPending(),
      }}
    >
      <View class="gap-3">
        <If when={target()}>
          {(server) => (
            <View class="rounded-[11px] border border-border bg-muted overflow-hidden">
              <Field testID="setup-confirm-url" label={t("setup.url")} value={displayUrl(server().url)} />
              <View class="border-t border-border">
                <Field testID="setup-confirm-fingerprint" label={t("service.fingerprint")} value={fingerprint(server().key) ?? server().key} mono />
              </View>
            </View>
          )}
        </If>
        <If when={warning()}>
          {(text) => (
            <DialogText testID="setup-confirm-warning" role="alert" tone={changed() ? "bad" : "warn"}>
              {text()}
            </DialogText>
          )}
        </If>
        <DialogText testID="setup-confirm-body" tone={signedIn() ? "warn" : "muted"}>
          {body()}
        </DialogText>
        <Notice inDialog />
      </View>
    </ConfirmDialog>
  );
}
