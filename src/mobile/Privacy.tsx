import { openUrl, signal, Text, View } from "nsh";
import { Button } from "nsh/base";
import { t } from "nsh/i18n";
import { RING } from "../ui/controls/base";
import { palette, SPACE, TYPE } from "./theme";

/** Opens the full privacy notice in the browser (PRIVACY.md on GitHub). False when nothing could open it. */
export async function openNotice(): Promise<boolean> {
  try {
    return (await openUrl(t("mobile.privacy.url"))).opened;
  } catch {
    return false;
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
        accessibilityLabel={t("mobile.settings.privacy")}
        accessibilityHint={t("mobile.privacy.linkHint")}
        onPress={() => void openNotice().then((opened) => failed.set(!opened))}
        hitSlop={{ left: SPACE.control, right: SPACE.control }}
        class={`min-h-[44px] items-center justify-center active:opacity-60 ${RING}`}
        style={{ paddingLeft: SPACE.control, paddingRight: SPACE.control }}
      >
        <Text class={`${TYPE.caption} underline`} style={{ color: palette().accent }}>
          {t("mobile.settings.privacy")}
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
