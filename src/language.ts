// The language the app shows: follow the system, or a choice the user made, kept in Storage.
//
// Text comes from `locales/app.yml` through NSH's `t`; this file only decides which language `t`
// reads. The app has two languages, `zh` (Simplified Chinese) and `en`. Any other system language
// reads as English, and a Chinese system language (`zh-CN`, `zh-Hans-CN`, ...) as `zh`.

import { signal, Storage, untracked } from "nsh";
import { setLocale, t } from "nsh/i18n";

/** What the user picked: the system's language, or one of ours. */
export type LanguagePreference = "system" | "zh" | "en";

/** The two languages the app has text in (the `app.lang` key of each). */
export type AppLanguage = "zh" | "en";

export const LANGUAGE_PREFERENCES: readonly LanguagePreference[] = ["system", "zh", "en"];

/** The Storage key of the choice. */
export const LANGUAGE_KEY = "dingo.language";

/** The locale tag each choice sets; `null` follows the system again. */
const TAGS: Record<LanguagePreference, string | null> = { system: null, zh: "zh-CN", en: "en" };

const preference = signal<LanguagePreference>("system");
const loaded = signal(false);
/** Set once the user chose: a read of Storage that finishes later must not overwrite it. */
let chosen = false;

function parse(value: string | null | undefined): LanguagePreference {
  return value === "zh" || value === "en" ? value : "system";
}

function apply(next: LanguagePreference): void {
  preference.set(next);
  try {
    setLocale(TAGS[next]);
  } catch (error) {
    console.warn("Dingo could not change the language", error);
  }
}

/** The user's choice (reactive). */
export function languagePreference(): LanguagePreference {
  return preference();
}

/** The language shown now, `zh` or `en` (reactive): what `t("app.lang")` says. */
export function currentLanguage(): AppLanguage {
  return t("app.lang") === "zh" ? "zh" : "en";
}

/** Whether the saved choice has been read (reactive). Until then the window shows no text of its own. */
export function languageReady(): boolean {
  return loaded();
}

/** Reads the saved choice and applies it. Without one the app follows the system. Never rejects. */
export async function initLanguage(): Promise<void> {
  try {
    const saved = await Storage.getItem(LANGUAGE_KEY);
    if (!chosen) apply(parse(saved));
  } catch (error) {
    console.warn("Dingo could not read the saved language", error);
  }
  loaded.set(true);
  // Another window of the app changed it.
  try {
    Storage.on("change", (change) => {
      if (change.key != null && change.key !== LANGUAGE_KEY) return;
      const next = parse(change.key == null ? null : change.value);
      if (next !== untracked(preference)) apply(next);
    });
  } catch {
    // No change events here: the choice then applies on the next launch.
  }
}

/** Shows the app in `next` at once and keeps the choice for the next launch. The session is untouched. */
export async function setLanguagePreference(next: LanguagePreference): Promise<void> {
  chosen = true;
  apply(next);
  loaded.set(true);
  try {
    if (next === "system") await Storage.removeItem(LANGUAGE_KEY);
    else await Storage.setItem(LANGUAGE_KEY, next);
  } catch (error) {
    console.warn("Dingo could not save the language", error);
  }
}
