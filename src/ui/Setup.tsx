// The setup page: paste a setup link (or type an address and key), then confirm what it names.
// It is the whole window while no service is set up, and opens from login and settings to change it.

import { signal, Text, untracked, View, type InputRef, type Signal } from "nsh";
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
import { Button } from "./controls/Button";
import { ConfirmDialog, DialogText } from "./controls/Dialog";
import { TextInput } from "./controls/TextInput";
import { DingoMark } from "./glyphs";
import { LanguagePicker } from "./LanguagePicker";
import { FONT_SIZE, LEADING, RADIUS, SPACE } from "./tokens";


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
          class={`text-center px-0.5 ${
            setupProblem() === "setup.same" ? (props.inDialog ? "text-muted-foreground" : "text-glass-muted") : "text-destructive"
          }`}
          style={{ fontSize: FONT_SIZE.footnote, lineHeight: LEADING.footnote }}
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
    kind: "url" | "key" = "url",
  ) => (
    <TextInput
      testID={testID}
      label={label}
      placeholder={placeholder}
      surface="glass"
      // An address or a key: nothing is capitalized or corrected, and a key is typed in a monospaced face.
      kind={kind}
      autoComplete="off"
      value={value()}
      onChange={(v) => {
        set(v);
        edited();
      }}
      ref={ref}
      onSubmit={() => (next ? next()?.focus() : submit())}
      returnKey={next ? "next" : "go"}
      autoFocus={autoFocus}
      disabled={busy() || setupLooking()}
    />
  );

  return (
    <View style={{ gap: SPACE.compact }}>
      <View class="items-center mb-3" style={{ gap: SPACE.compact }}>
        <If when={!configured()}>
          <DingoMark size={48} />
        </If>
        <Text role="header" class="text-center text-glass-ink" style={{ fontSize: FONT_SIZE.headline, fontWeight: "600" }}>
          {configured() ? t("setup.changeTitle") : t("status.unconfigured")}
        </Text>
        <Text testID="setup-help" class="text-center text-glass-muted" style={{ fontSize: FONT_SIZE.footnote, lineHeight: LEADING.help }}>
          {manual() ? t("setup.manualHelp") : t("setup.linkHelp")}
        </Text>
      </View>

      <If when={manual()} else={input("setup-link", t("setup.link"), "dingo://setup?url=…&key=…", link, (v) => link.set(v), true)}>
        <View style={{ gap: SPACE.compact }}>
          {input("setup-url", t("setup.url"), "https://dingo.example.com", url, (v) => url.set(v), true, () => keyInput)}
          {input("setup-key", t("setup.keyOptional"), t("setup.keyOptionalPlaceholder"), key, (v) => key.set(v), false, undefined, (r) => (keyInput = r), "key")}
        </View>
      </If>
      <If when={!setupPending()}>
        <Notice />
      </If>
      <Button
        testID="setup-continue"
        label={setupLooking() ? t("setup.looking") : t("setup.continue")}
        loading={setupLooking()}
        disabled={busy() || setupLooking()}
        onPress={submit}
        class="mt-1.5"
      />
      <Button
        testID="setup-mode"
        label={manual() ? t("setup.useLink") : t("setup.useFields")}
        variant="text"
        size="compact"
        surface="glass"
        onPress={() => {
          manual.set(!untracked(manual));
          edited();
        }}
        class="self-center"
      />
      <If when={snapshot().hasDefaultServer && snapshot().isCustomServer}>
        <Button testID="setup-reset" label={t("service.useDefault")} variant="text" size="compact" surface="glass" disabled={busy()} onPress={askReset} class="self-center" />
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
      <Text class="text-muted-foreground" style={{ fontSize: FONT_SIZE.micro }}>{props.label}</Text>
      <Text testID={props.testID} style={{ fontSize: FONT_SIZE.caption }} class={`text-popover-foreground ${props.mono ? "font-mono" : ""}`}>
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
            <View class="border border-border bg-muted overflow-hidden" style={{ borderRadius: RADIUS.control }}>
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
