import { nativeComponent, safeAreaInsets, signal, Text, View } from "nsh";
import { Button, Dialog } from "nsh/base";
import { t } from "nsh/i18n";
import { isAndroid } from "./capability";
import { readLink } from "./service";
import type { Offer } from "./state";
import { SPACE } from "./theme";

const QRScanner = nativeComponent<
  { active: boolean },
  { scan: { link: string }; invalid: null; error: { reason: "permission" | "unavailable" } }
>("dingo.qr-scanner", { props: ["active"], events: ["scan", "invalid", "error"] });

export function ScanDialog(props: { testID: string; onFinish: (offer?: Offer) => void }) {
  const insets = safeAreaInsets();
  const invalid = signal(false);
  const cancel = () => props.onFinish();

  return (
    <Dialog
      presentation="fullScreen"
      accessibilityLabel={t("mobile.login.scan")}
      onCancel={cancel}
      class="flex-1 bg-black"
      // Android: the camera preview runs under the status bar, whose icons stay light over it. The system back
      // button reaches `onCancel` first (a dialog takes it before the tabs and stacks behind).
      android={{ statusBarTranslucent: true }}
      statusBar={isAndroid() ? { foreground: "light" } : undefined}
    >
      <View
        class="flex-row items-center"
        style={{ paddingTop: insets().top, paddingLeft: insets().left + SPACE.page, gap: SPACE.page }}
      >
        <Button testID="scan-cancel" class="min-h-[44px] min-w-[44px] justify-center active:opacity-60" onPress={cancel}>
          <Text class="text-white text-[16px]">{t("mobile.trust.cancel")}</Text>
        </Button>
        <Text class="flex-1 text-white text-[17px] font-semibold">{t("mobile.login.scan")}</Text>
      </View>
      <QRScanner
        testID={props.testID}
        class="flex-1"
        active={true}
        onInvalid={() => invalid.set(true)}
        onScan={({ link }) => props.onFinish(readLink(link))}
        onError={({ reason }) => props.onFinish({
          problem: () => reason === "permission" ? t(isAndroid() ? "mobile.scan.permissionAndroid" : "mobile.scan.permission") : t("mobile.err.scanUnavailable"),
        })}
      />
      <Text
        accessibilityLiveRegion="polite"
        class="text-center text-white text-[16px]"
        style={{
          paddingTop: SPACE.control,
          paddingBottom: insets().bottom + SPACE.control,
          paddingLeft: insets().left + SPACE.page,
          paddingRight: insets().right + SPACE.page,
        }}
      >
        {invalid() ? t("mobile.scan.invalid") : t("mobile.scan.instruction")}
      </Text>
    </Dialog>
  );
}
