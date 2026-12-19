// The language control on a phone: follow the system, 简体中文 or English, applied at once and kept.

import { View } from "nsh";
import { t } from "nsh/i18n";
import { LANGUAGE_PREFERENCES, languagePreference, setLanguagePreference, type LanguagePreference } from "../language";
import { Segmented } from "./parts";

/** Each choice by name; the two languages are written in themselves, so they can be found from the wrong one. */
function name(pref: LanguagePreference): string {
  return pref === "system" ? t("lang.system") : pref === "zh" ? t("lang.zh") : t("lang.en");
}

export function LanguageChoice() {
  return (
    <View class="w-full">
      <Segmented
        testID="language-picker"
        label={t("lang.label")}
        options={LANGUAGE_PREFERENCES.map((id) => ({ id, label: name(id) }))}
        value={languagePreference()}
        onChange={(next) => void setLanguagePreference(next)}
      />
    </View>
  );
}
