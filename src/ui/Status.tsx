import { Text, View } from "nsh";
import { t } from "nsh/i18n";
import { snapshot } from "../client";
import { languageReady } from "../language";
import { DingoMark } from "./glyphs";

/** Before the first snapshot arrives. */
export function Loading() {
  return (
    <View class="flex-1 items-center justify-center gap-4 pb-12" accessibilityLiveRegion="polite">
      <DingoMark size={48} />
      {/* No words until the saved language is read, so the window never flashes the wrong one. */}
      <Text testID="loading" class="text-[13px] text-[rgba(235,235,245,0.56)]">
        {languageReady() ? snapshot().error ?? t("status.loading") : ""}
      </Text>
    </View>
  );
}
