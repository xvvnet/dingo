import { computed, lifecycle, nativeComponent, safeAreaInsets, Scroll, signal, Text, View, type NativeComponentRef } from "nsh";
import { Button, Dialog } from "nsh/base";
import { t } from "nsh/i18n";
import { isAndroid } from "./capability";
import { readLink } from "./service";
import type { Offer } from "./state";
import { RADIUS, SPACE } from "./theme";

type CameraError = "permission" | "blocked" | "unavailable";
type CameraState = "ready" | "prompt" | CameraError;
type ImageState = "reading" | "invalid" | "unavailable" | "cancelled";

const QRScanner = nativeComponent<
  { active: boolean },
  {
    scan: { link: string };
    invalid: null;
    error: { reason: CameraError };
    camera: { state: "ready" | "prompt" };
    image: { state: ImageState };
  }
>("dingo.qr-scanner", { props: ["active"], events: ["scan", "invalid", "error", "camera", "image"] });

export function ScanDialog(props: { testID: string; onFinish: (offer?: Offer) => void }) {
  const insets = safeAreaInsets();
  const android = isAndroid();
  const camera = signal<CameraState>("ready");
  const feedback = signal<ImageState | "invalidCode" | null>(null);
  const reading = () => feedback() === "reading";
  const cancel = () => props.onFinish();
  let scanner: NativeComponentRef | undefined;

  const cameraAction = computed(() => {
    if (!android || reading()) return null;
    switch (camera()) {
      case "ready":
        return null;
      case "blocked":
        return { message: t("mobile.scan.permissionAndroid"), label: t("mobile.scan.openSettings"), command: "openSettings" };
      case "unavailable":
        return { message: t("mobile.scan.cameraUnavailable"), label: t("mobile.scan.retryCamera"), command: "retry" };
      default:
        return {
          message: camera() === "permission" ? t("mobile.scan.cameraDenied") : t("mobile.scan.cameraPrompt"),
          label: t("mobile.scan.allowCamera"),
          command: "requestCamera",
        };
    }
  });
  const instruction = () => {
    switch (feedback()) {
      case "reading": return t("mobile.scan.reading");
      case "invalid": return t("mobile.scan.invalidImage");
      case "unavailable": return t("mobile.scan.pickerUnavailable");
    }
    if (camera() !== "ready") return "";
    return feedback() === "invalidCode" ? t("mobile.scan.invalid") : t("mobile.scan.instruction");
  };
  const sides = () => ({ paddingLeft: insets().left + SPACE.page, paddingRight: insets().right + SPACE.page });

  return (
    <Dialog
      presentation="fullScreen"
      accessibilityLabel={t("mobile.login.scan")}
      onCancel={cancel}
      class="flex-1 bg-black"
      android={{ statusBarTranslucent: true }}
      statusBar={android ? { foreground: "light" } : undefined}
    >
      <View class="flex-row items-center" style={{ paddingTop: insets().top, ...sides(), gap: SPACE.page }}>
        <Button
          testID="scan-cancel"
          accessibilityLabel={t("mobile.trust.cancel")}
          class="min-h-[48px] min-w-[48px] justify-center active:opacity-60"
          onPress={cancel}
        >
          <Text class="text-white text-[16px]">{t("mobile.trust.cancel")}</Text>
        </Button>
        <Text class="flex-1 text-white text-[17px] font-semibold">{t("mobile.login.scan")}</Text>
      </View>
      <View class="flex-1">
        <QRScanner
          ref={(node) => { scanner = node; }}
          testID={props.testID}
          class="absolute inset-0"
          active={!android || lifecycle() === "active"}
          onInvalid={() => feedback.set("invalidCode")}
          onScan={({ link }) => props.onFinish(readLink(link))}
          onError={({ reason }) => {
            if (android) camera.set(reason);
            else props.onFinish({ problem: () => reason === "permission" ? t("mobile.scan.permission") : t("mobile.err.scanUnavailable") });
          }}
          onCamera={({ state }) => camera.set(state)}
          onImage={({ state }) => feedback.set(state)}
        />
        <If when={cameraAction()}>
          {(action) => (
            <Scroll class="flex-1" contentClass="grow items-center justify-center" contentStyle={{ ...sides(), gap: SPACE.page }}>
              <Text accessibilityLiveRegion="polite" class="text-center text-white text-[16px]">{action().message}</Text>
              <Button
                testID="scan-camera"
                accessibilityLabel={action().label}
                class="min-h-[48px] justify-center bg-white active:opacity-60"
                style={{ borderRadius: RADIUS.pill, paddingHorizontal: SPACE.page }}
                onPress={() => scanner?.command(action().command)}
              >
                <Text class="text-center text-black text-[16px] font-semibold">{action().label}</Text>
              </Button>
            </Scroll>
          )}
        </If>
      </View>
      <View style={{ ...sides(), paddingTop: SPACE.control, paddingBottom: insets().bottom + SPACE.control, gap: SPACE.control }}>
        <If when={instruction()}>
          <Text testID="scan-instruction" accessibilityLiveRegion="polite" class="text-center text-white text-[16px]">
            {instruction()}
          </Text>
        </If>
        <If when={android}>
          <Button
            testID="scan-photo"
            accessibilityLabel={t("mobile.scan.pickImage")}
            busy={reading()}
            disabled={reading()}
            class="min-h-[48px] justify-center items-center border border-white active:opacity-60 disabled:opacity-50"
            style={{ borderRadius: RADIUS.pill }}
            onPress={() => scanner?.command("pickImage")}
          >
            <Text class="text-white text-[16px] font-medium">{t("mobile.scan.pickImage")}</Text>
          </Button>
        </If>
      </View>
    </Dialog>
  );
}
