import { computed, lifecycle, nativeComponent, safeAreaInsets, Scroll, signal, Text, View, type NativeComponentRef } from "nsh";
import { Button as Pressable, Dialog } from "nsh/base";
import { Button } from "../ui/controls/Button";
import { RING } from "../ui/controls/base";
import { t } from "nsh/i18n";
import { isAndroid } from "./capability";
import { readLink } from "./service";
import type { Offer } from "./state";
import { SPACE, TYPE } from "./theme";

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
        {/* The header is always black, even in light appearance. Keep its cancel label white. */}
        <Pressable
          testID="scan-cancel"
          accessibilityLabel={t("mobile.trust.cancel")}
          class={`min-h-[48px] min-w-[48px] justify-center active:opacity-60 ${RING}`}
          onPress={cancel}
        >
          <Text class={`text-white ${TYPE.body}`}>{t("mobile.trust.cancel")}</Text>
        </Pressable>
        <Text class={`flex-1 text-white ${TYPE.headline} font-semibold`}>{t("mobile.login.scan")}</Text>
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
              <Text accessibilityLiveRegion="polite" class={`text-center text-white ${TYPE.body}`}>{action().message}</Text>
              <Button
                testID="scan-camera"
                label={action().label}
                class="max-w-full"
                onPress={() => scanner?.command(action().command)}
              />
            </Scroll>
          )}
        </If>
      </View>
      <View style={{ ...sides(), paddingTop: SPACE.control, paddingBottom: insets().bottom + SPACE.control, gap: SPACE.control }}>
        <If when={instruction()}>
          <Text testID="scan-instruction" accessibilityLiveRegion="polite" class={`text-center text-white ${TYPE.body}`}>
            {instruction()}
          </Text>
        </If>
        <If when={android}>
          <Button
            testID="scan-photo"
            label={t("mobile.scan.pickImage")}
            loading={reading()}
            disabled={reading()}
            onPress={() => scanner?.command("pickImage")}
          />
        </If>
      </View>
    </Dialog>
  );
}
