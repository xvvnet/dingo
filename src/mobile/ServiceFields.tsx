// The service's fields, shared by the login page and the change-service page: the address (or a whole setup
// link pasted into it), an optional public key, and scanning a setup code. The camera opens only when the
// user taps Scan; a link only fills the fields in.

import { cleanup, computed, fontScale, lifecycle, linkedSignal, signal, Text, untracked, View, type InputRef, type Signal } from "nsh";
import { t } from "nsh/i18n";
import { Button } from "../ui/controls/Button";
import { STACK_SCALE } from "../ui/controls/Row";
import { TextInput } from "../ui/controls/TextInput";
import { Lucide } from "../ui/icons/Icon";
import { colors, FONT_SIZE, SPACE } from "../ui/tokens";
import { isAndroid, scannerAvailable } from "./capability";
import { ScanDialog } from "./ScanDialog";
import { fingerprint } from "../setupLink";
import { addressText, isLink, readLink } from "./service";
import { receiveOffers, takePendingOffer, type Offer } from "./state";

export interface ServiceForm {
  address: Signal<string>;
  key: Signal<string>;
  showKey: Signal<boolean>;
  problem: Signal<(() => string) | null>;
}

/** What a link's service puts in the fields, or why it was refused. */
function offerFields(o: Offer): { address: string; key: string; showKey: boolean; problem: (() => string) | null } {
  if ("problem" in o) return { address: "", key: "", showKey: false, problem: o.problem };
  return { address: addressText(o.server.url), key: o.server.key, showKey: true, problem: null };
}

/** A form starts out filled in by a link that was waiting for it (nothing is written: the fields are born with it). */
export function serviceForm(address = ""): ServiceForm {
  const o = takePendingOffer();
  if (!o) return { address: signal(address), key: signal(""), showKey: signal(false), problem: signal(null) };
  const f = offerFields(o);
  // A refused link leaves the address the page began with.
  return { address: signal("problem" in o ? address : f.address), key: signal(f.key), showKey: signal(f.showKey), problem: signal(f.problem) };
}

/** Fills the form from a link's service, pinning its key, or shows why the link was refused. */
export function applyOffer(form: ServiceForm, o: Offer): void {
  if ("problem" in o) {
    form.problem.set(o.problem);
    return;
  }
  form.address.set(addressText(o.server.url));
  form.key.set(o.server.key);
  form.showKey.set(true);
  form.problem.set(null);
}

/**
 * `onSubmit`: the return key of the last field shown (the key's, or the address's while the key is hidden), which
 * submits the page the fields are on. The address's own return key moves to the key field when it is shown.
 */
export function ServiceFields(props: { form: ServiceForm; disabled?: boolean; testPrefix: string; onEdit?: () => void; onSubmit?: () => void }) {
  const f = props.form;
  let keyInput: InputRef | null = null;
  // The key field exists only while it is shown: a ref left from when it was is no field to focus.
  const toKey = () => {
    if (untracked(f.showKey) && keyInput && !props.disabled) keyInput.focus();
  };
  // Android pauses the camera natively. Keep the dialog mounted across the system picker and app settings
  // so their results reach the same scanner. iOS dismisses on background, but keeps a permission prompt.
  const away = computed(() => !isAndroid() && lifecycle() === "background");
  const scanning = linkedSignal(() => {
    away();
    return false;
  });
  // A link opened from the system fills the fields in, from the listener that got it (one that came before this page
  // was shown filled them in when the form was made).
  cleanup(
    receiveOffers((o) => {
      scanning.set(false);
      applyOffer(f, o);
    }),
  );
  const pinned = () => {
    const fp = f.key().trim() ? fingerprint(f.key().trim()) : null;
    return fp ? t("mobile.login.keyPinned", { fingerprint: fp }) : null;
  };

  return (
    <View style={{ gap: SPACE.compact }}>
      <If when={scanning()}>
        <ScanDialog
          testID={props.testPrefix + "-qr-scanner"}
          onFinish={(result) => {
            if (!untracked(scanning)) return;
            scanning.set(false);
            if (result) applyOffer(f, result);
          }}
        />
      </If>
      <TextInput
        testID={`${props.testPrefix}-server`}
        label={t("mobile.login.server")}
        placeholder={t("mobile.login.serverPlaceholder")}
        kind="url"
        value={f.address()}
        onChange={(value) => {
          f.problem.set(null);
          props.onEdit?.();
          // A whole setup link pasted into the address fills both fields at once.
          if (isLink(value)) applyOffer(f, readLink(value));
          else f.address.set(value);
        }}
        onSubmit={() => (untracked(f.showKey) ? toKey() : props.onSubmit?.())}
        // With the key field below, return hands the focus on and the keyboard stays; without it, it submits.
        returnKey={f.showKey() ? "next" : props.onSubmit ? "go" : "done"}
        disabled={props.disabled}
        trailing={
          <Button
            testID={`${props.testPrefix}-scan`}
            variant="secondary"
            size="compact"
            icon={Lucide.ScanQrCode}
            label={t("mobile.login.scanShort")}
            accessibilityLabel={t("mobile.login.scan")}
            loading={scanning()}
            disabled={props.disabled}
            class="mr-2"
            onPress={() => {
              if (scannerAvailable()) scanning.set(true);
              else f.problem.set(() => t("mobile.err.scanUnavailable"));
            }}
          />
        }
      />
      <If when={f.showKey()}>
        <TextInput
          testID={`${props.testPrefix}-key`}
          label={t("mobile.login.key")}
          placeholder={t("mobile.login.keyPlaceholder")}
          // A key is typed as it is: no capitals or corrections added, no autofill offered, and in a monospaced face.
          kind="key"
          value={f.key()}
          onChange={(value) => {
            f.problem.set(null);
            props.onEdit?.();
            f.key.set(value);
          }}
          ref={(r: InputRef) => (keyInput = r)}
          onSubmit={() => props.onSubmit?.()}
          returnKey={props.onSubmit ? "go" : "done"}
          disabled={props.disabled}
        />
      </If>
      {/* The pinned line is a fingerprint to be read in full, so it wraps between its groups instead of being cut; with
          large text it takes the width the page has and the toggle goes under it. */}
      <View
        class={fontScale() > STACK_SCALE ? "flex-col items-start" : "flex-row items-center"}
        style={{ minHeight: 32, gap: SPACE.compact, paddingLeft: SPACE.card }}
      >
        <Text
          testID={`${props.testPrefix}-pinned`}
          class={fontScale() > STACK_SCALE ? "self-stretch font-mono" : "flex-1 font-mono"}
          style={{ color: colors().muted, fontSize: FONT_SIZE.footnote }}
        >
          {f.showKey() ? (pinned() ?? "") : ""}
        </Text>
        <Button
          testID={`${props.testPrefix}-key-toggle`}
          variant="text"
          size="compact"
          label={f.showKey() ? t("mobile.login.keyHide") : t("mobile.login.keyShow")}
          disabled={props.disabled}
          onPress={() => {
            const next = !untracked(f.showKey);
            f.showKey.set(next);
            if (!next) f.key.set("");
            f.problem.set(null);
          }}
        />
      </View>
    </View>
  );
}
