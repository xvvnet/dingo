// The language control: follow the system, 简体中文 or English. A segmented control (`Segmented` of the controls) on the
// glass, that fits a 360 pt window.

import { View } from "nsh";
import { t } from "nsh/i18n";
import { LANGUAGE_PREFERENCES, languageName, languagePreference, setLanguagePreference, type LanguagePreference } from "../language";
import { Segmented } from "./controls/Segmented";

/**
 * The choices, built once. The segmented control keeps a segment for as long as its option object is the same one, so
 * these must not be made again on each render: a language change would then unmount and mount every segment (and drop
 * the focus on the one just pressed). The name is a getter, read where it is painted and named, so it follows the language.
 * The two languages are always written in themselves, so they can be found from the wrong one.
 */
const OPTIONS = LANGUAGE_PREFERENCES.map((id: LanguagePreference) => ({
  id,
  get label() {
    return languageName(id);
  },
}));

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
        options={OPTIONS}
        value={languagePreference()}
        onChange={(pref) => void setLanguagePreference(pref)}
      />
    </View>
  );
}
