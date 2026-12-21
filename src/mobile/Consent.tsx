// What signing in sends, told once before it is sent. The login page carries no standing explanation: the first
// time an account would go to a service, one native alert says which service gets what and why, can be
// cancelled, and opens the full notice. For a service not yet trusted that alert is the trust question itself
// (fingerprint included), so there is never a second one on top. After the user agrees, that service is not
// asked about again: the choice is kept in Storage by its address.

import { openUrl, signal, Storage, Text, untracked, View } from "nsh";
import { AlertDialog, Button } from "nsh/base";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { fingerprint } from "../setupLink";
import { RING } from "../ui/controls/base";
import { palette, SPACE, TYPE } from "./theme";
import { addressText, confirmTrust, verdict, type Candidate } from "./service";

/** The Storage key of the addresses of the services the user agreed to send an account to (a JSON list). */
export const DISCLOSED_KEY = "dingo.mobile.disclosed";
const KEPT = 8;

async function read(): Promise<string[]> {
  try {
    const raw = await Storage.getItem(DISCLOSED_KEY);
    const list: unknown = raw ? JSON.parse(raw) : [];
    return Array.isArray(list) ? list.filter((u): u is string => typeof u === "string") : [];
  } catch {
    return [];
  }
}

async function remember(url: string): Promise<void> {
  try {
    const list = (await read()).filter((u) => u !== url);
    list.push(url);
    await Storage.setItem(DISCLOSED_KEY, JSON.stringify(list.slice(-KEPT)));
  } catch {
    // Not kept: the next sign-in asks again, which is the safe side.
  }
}

/** Opens the full privacy notice in the browser (PRIVACY.md on GitHub). False when nothing could open it. */
export async function openNotice(): Promise<boolean> {
  try {
    return (await openUrl(t("mobile.privacy.url"))).opened;
  } catch {
    return false;
  }
}

/**
 * Whether the user may send their account to `c` now. A service already agreed to and trusted needs no
 * question. Otherwise one alert: for a new or changed key it is the trust question with what is sent added;
 * for the service in use it is the disclosure alone. Its buttons: cancel, the notice (which opens it and asks
 * again on return), and go on.
 */
export async function confirmSend(c: Candidate): Promise<boolean> {
  const known = (await read()).includes(c.url);
  // Disclosed before: only a service not trusted yet (or a changed key) still has a question to ask.
  if (known) return confirmTrust(c);

  const v = verdict(c);
  const server = addressText(c.url);
  const fp = fingerprint(c.key) ?? "—";
  const details = t("mobile.consent.details");
  const base =
    v === "changed"
      ? { title: t("mobile.trust.changedTitle"), text: t("mobile.trust.changedBody", { server, old: fingerprint(untracked(snapshot).serverKey) ?? "—", fingerprint: fp }) }
      : v === "new"
        ? { title: t("mobile.trust.title"), text: t(c.found ? "mobile.trust.bodyFound" : "mobile.trust.body", { server, fingerprint: fp }) }
        : { title: t("mobile.consent.title"), text: server };
  const ok =
    v === "changed"
      ? { id: "ok", label: t("mobile.trust.changedConfirm"), role: "destructive" as const }
      : v === "new"
        ? { id: "ok", label: t("mobile.trust.confirm"), role: "default" as const }
        : { id: "ok", label: t("mobile.consent.confirm"), role: "default" as const };

  let unopened = false;
  for (;;) {
    let result;
    try {
      result = await AlertDialog.show({
        title: base.title,
        description: `${base.text}\n\n${details}${unopened ? `\n\n${t("mobile.privacy.url")}` : ""}`,
        actions: [{ id: "cancel", label: t("mobile.trust.cancel"), role: "cancel" }, { id: "notice", label: t("mobile.consent.notice"), role: "default" }, ok],
      });
    } catch {
      // No dialog could be shown: nothing is agreed to.
      return false;
    }
    if (result.action === "notice") {
      unopened = !(await openNotice());
      continue;
    }
    if (result.action !== "ok") return false;
    await remember(c.url);
    return true;
  }
}

/** A small link to the full privacy notice. If the browser cannot open it, the address is shown to copy. */
export function NoticeLink(props: { testID: string }) {
  const failed = signal(false);
  return (
    <View class="items-center">
      <Button
        testID={props.testID}
        role="link"
        accessibilityLabel={t("mobile.privacy.linkLabel")}
        accessibilityHint={t("mobile.privacy.linkHint")}
        onPress={() => void openNotice().then((opened) => failed.set(!opened))}
        hitSlop={{ left: SPACE.control, right: SPACE.control }}
        class={`min-h-[44px] items-center justify-center active:opacity-60 ${RING}`}
        style={{ paddingLeft: SPACE.control, paddingRight: SPACE.control }}
      >
        <Text class={`${TYPE.caption} underline`} style={{ color: palette().accent }}>
          {t("mobile.privacy.link")}
        </Text>
      </Button>
      <If when={failed()}>
        <View selectable>
          <Text testID={`${props.testID}-url`} class={`${TYPE.footnote} text-center`} style={{ color: palette().muted, paddingLeft: SPACE.card, paddingRight: SPACE.card, paddingBottom: SPACE.compact }}>
            {t("mobile.privacy.url")}
          </Text>
        </View>
      </If>
    </View>
  );
}
