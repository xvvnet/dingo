// The service's fields, shared by the login page and the change-service page: the address (or a whole setup
// link pasted into it), an optional public key, and scanning a setup code. The camera opens only when the
// user taps Scan; a link only fills the fields in.

import { effect, signal, Text, untracked, View, type Signal } from "nsh";
import { Button, Input } from "nsh/base";
import { t } from "nsh/i18n";
import { scanSetupLink } from "../discovery";
import { fingerprint } from "../setup";
import { palette, RADIUS, SPACE } from "./theme";
import { addressText, isLink, readLink } from "./service";
import { putOffer, takeOffer, type Offer } from "./state";

export interface ServiceForm {
  address: Signal<string>;
  key: Signal<string>;
  showKey: Signal<boolean>;
  problem: Signal<(() => string) | null>;
}

export function serviceForm(address = ""): ServiceForm {
  return { address: signal(address), key: signal(""), showKey: signal(false), problem: signal(null) };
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

/** Opens the camera (only now) and offers what it read. A cancelled scan says nothing. */
export async function scan(): Promise<void> {
  let link: string;
  try {
    link = await scanSetupLink();
  } catch (error) {
    const message = error instanceof Error ? error.message.trim() : "";
    if (message === "" || /cancel/i.test(message)) return;
    putOffer({ problem: () => (/unsupported|unavailable|unknown action|not available/i.test(message) ? t("mobile.err.scanUnavailable") : t("mobile.err.scan", { message })) });
    return;
  }
  putOffer(readLink(link));
}

export const INPUT = "min-h-[44px] text-[16px]";

export function ServiceFields(props: { form: ServiceForm; disabled?: boolean; testPrefix: string; onEdit?: () => void }) {
  const f = props.form;
  const scanning = signal(false);
  // A link opened from the system or scanned fills the fields in (the page that shows them takes it).
  effect(() => {
    const o = takeOffer();
    if (o) untracked(() => applyOffer(f, o));
  });
  const pinned = () => {
    const fp = f.key().trim() ? fingerprint(f.key().trim()) : null;
    return fp ? t("mobile.login.keyPinned", { fingerprint: fp }) : null;
  };
  const inputStyle = () => ({ color: palette().ink, placeholderColor: palette().faint, caretColor: palette().accent });

  return (
    <View style={{ gap: SPACE.compact }}>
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
            keyboardType="url"
            autoComplete="url"
            autoCapitalize="none"
            autoCorrect={false}
            returnKeyType="next"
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
              scanning.set(true);
              void scan().finally(() => scanning.set(false));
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
              returnKeyType="next"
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
