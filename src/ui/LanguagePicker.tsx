// The language control: follow the system, 简体中文 or English. A segmented switch that fits a 360 pt window.

import { Text, View } from "nsh";
import { Tab, Tabs } from "nsh/base";
import { t } from "nsh/i18n";
import { LANGUAGE_PREFERENCES, languagePreference, setLanguagePreference, type LanguagePreference } from "../language";

/** The name of each choice. The two languages are always written in themselves, so they can be found from the wrong one. */
function name(pref: LanguagePreference): string {
  return pref === "system" ? t("lang.system") : pref === "zh" ? t("lang.zh") : t("lang.en");
}

/**
 * Choosing applies at once and is kept for the next launch. `wide` stretches it over the row (settings);
 * the default is a compact control for the login and unconfigured pages.
 */
export function LanguagePicker(props: { wide?: boolean }) {
  return (
    <View class={`items-center ${props.wide ? "" : "mt-3"}`}>
      <Tabs
        testID="language-picker"
        accessibilityLabel={t("lang.label")}
        orientation="horizontal"
        class={`flex-row p-[2px] rounded-lg bg-white/[0.07] border border-white/[0.08] ${props.wide ? "self-stretch" : "max-w-full"}`}
        indicatorClass="inset-y-[2px] rounded-md bg-white/[0.16] shadow-sm"
      >
        <Each of={LANGUAGE_PREFERENCES}>
          {(pref) => (
            <Tab
              testID={`language-${pref()}`}
              accessibilityLabel={name(pref())}
              selected={languagePreference() === pref()}
              onPress={() => void setLanguagePreference(pref())}
              class={`px-2.5 py-[3px] rounded-md items-center justify-center min-w-0 ${props.wide ? "flex-1" : ""}`}
            >
              <Text class={`text-[11px] line-clamp-1 ${languagePreference() === pref() ? "text-white" : "text-white/60"}`}>{name(pref())}</Text>
            </Tab>
          )}
        </Each>
      </Tabs>
    </View>
  );
}
