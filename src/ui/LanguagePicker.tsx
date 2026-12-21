// The language control: follow the system, 简体中文 or English. A segmented control (`Segmented` of the controls) on the
// glass, that fits a 360 pt window.

import { View } from "nsh";
import { t } from "nsh/i18n";
import { LANGUAGE_PREFERENCES, languagePreference, setLanguagePreference, type LanguagePreference } from "../language";
import { Segmented } from "./controls/Segmented";

/** The name of each choice. The two languages are always written in themselves, so they can be found from the wrong one. */
function name(pref: LanguagePreference): string {
  return pref === "system" ? t("lang.system") : pref === "zh" ? t("lang.zh") : t("lang.en");
}

/**
 * Choosing applies at once and is kept for the next launch. `wide` stretches it over the row (settings);
 * the default is a compact control for the login and unconfigured pages. Each choice's test id is `language-picker-<id>`.
 */
export function LanguagePicker(props: { wide?: boolean }) {
  return (
    <View class={props.wide ? "" : "items-center mt-3"}>
      <Segmented
        testID="language-picker"
        label={t("lang.label")}
        surface="glass"
        fit={!props.wide}
        options={LANGUAGE_PREFERENCES.map((pref) => ({ id: pref, label: name(pref) }))}
        value={languagePreference()}
        onChange={(pref) => void setLanguagePreference(pref)}
      />
    </View>
  );
}
