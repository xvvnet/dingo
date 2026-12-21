// The service's fields, shared by the login page and the change-service page: the address (or a whole setup
// link pasted into it), an optional public key, and scanning a setup code. The camera opens only when the
// user taps Scan; a link only fills the fields in.

import { cleanup, computed, lifecycle, linkedSignal, signal, Text, untracked, View, type InputRef, type Signal } from "nsh";
import { Button, Input } from "nsh/base";
import { t } from "nsh/i18n";
import { isAndroid, scannerAvailable } from "./capability";
import { ScanDialog } from "./ScanDialog";
import { fingerprint } from "../setupLink";
import { palette, RADIUS, SPACE } from "./theme";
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

export const INPUT = "min-h-[44px] text-[16px]";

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
  const inputStyle = () => ({ color: palette().ink, placeholderColor: palette().faint, caretColor: palette().accent });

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
      <View class="overflow-hidden" style={{ backgroundColor: palette().card, borderRadius: RADIUS.card }}>
        <View class="flex-row items-center" style={{ gap: SPACE.compact, paddingLeft: SPACE.card, paddingRight: SPACE.compact }}>
          <Input
            testID={`${props.testPrefix}-server`}
            accessibilityLabel={t("mobile.login.server")}
            placeholder={t("mobile.login.serverPlaceholder")}
            value={f.address()}
            onChange={(e) => {
              f.problem.set(null);
              props.onEdit?.();
              // A whole setup link pasted into the address fills both fields at once.
              if (isLink(e.value)) applyOffer(f, readLink(e.value));
              else f.address.set(e.value);
            }}
            onSubmit={() => (untracked(f.showKey) ? toKey() : props.onSubmit?.())}
            // With the key field below, return hands the focus on and the keyboard stays; without it, it submits.
            submitBehavior={f.showKey() ? "submit" : "blurAndSubmit"}
            keyboardType="url"
            autoComplete="url"
            autoCapitalize="none"
            autoCorrect={false}
            returnKeyType={f.showKey() ? "next" : props.onSubmit ? "go" : "done"}
            readonly={props.disabled}
            class={`flex-1 min-w-0 ${INPUT}`}
            style={inputStyle()}
          />
          <Button
            testID={`${props.testPrefix}-scan`}
            accessibilityLabel={t("mobile.login.scan")}
            busy={scanning()}
            disabled={props.disabled || scanning()}
            hitSlop={SPACE.compact}
            onPress={() => {
              if (scannerAvailable()) scanning.set(true);
              else f.problem.set(() => t("mobile.err.scanUnavailable"));
            }}
            class="min-h-[36px] shrink-0 items-center justify-center active:opacity-60 disabled:opacity-40"
            style={{ backgroundColor: palette().fill, borderRadius: RADIUS.pill, paddingLeft: SPACE.control, paddingRight: SPACE.control }}
          >
            <Text class="text-[13px] font-medium line-clamp-1" style={{ color: palette().accent }}>
              {t("mobile.login.scanShort")}
            </Text>
          </Button>
        </View>
        <If when={f.showKey()}>
          <View style={{ marginLeft: SPACE.card, paddingRight: SPACE.card, borderTopWidth: 0.5, borderColor: palette().line }}>
            <Input
              testID={`${props.testPrefix}-key`}
              accessibilityLabel={t("mobile.login.key")}
              placeholder={t("mobile.login.keyPlaceholder")}
              value={f.key()}
              onChange={(e) => {
                f.problem.set(null);
                props.onEdit?.();
                f.key.set(e.value);
              }}
              autoCapitalize="none"
              autoCorrect={false}
              autoComplete="off"
              ref={(r: InputRef) => (keyInput = r)}
              onSubmit={() => props.onSubmit?.()}
              returnKeyType={props.onSubmit ? "go" : "done"}
              readonly={props.disabled}
              class={`font-mono ${INPUT}`}
              style={inputStyle()}
            />
          </View>
        </If>
      </View>
      <View class="flex-row items-center min-h-[28px]" style={{ gap: SPACE.compact, paddingLeft: SPACE.card, paddingRight: SPACE.card }}>
        <Text testID={`${props.testPrefix}-pinned`} class="flex-1 text-[12px] font-mono line-clamp-1" style={{ color: palette().muted }}>
          {f.showKey() ? (pinned() ?? "") : ""}
        </Text>
        <Button
          testID={`${props.testPrefix}-key-toggle`}
          accessibilityLabel={f.showKey() ? t("mobile.login.keyHide") : t("mobile.login.keyShow")}
          disabled={props.disabled}
          hitSlop={SPACE.compact}
          onPress={() => {
            const next = !untracked(f.showKey);
            f.showKey.set(next);
            if (!next) f.key.set("");
            f.problem.set(null);
          }}
          class="active:opacity-60"
        >
          <Text class="text-[13px]" style={{ color: palette().accent }}>
            {f.showKey() ? t("mobile.login.keyHide") : t("mobile.login.keyShow")}
          </Text>
        </Button>
      </View>
    </View>
  );
}
