import { Languages } from "lucide-solid";
import { LANGUAGE_NAMES, LANGUAGE_TAGS, type Translator } from "../i18n";
import type { Language } from "../shared";

/** One toggle that names the language it switches to. */
export function LanguageButton(props: { lang: () => Language; t: Translator; onChange(next: Language): void; class?: string }) {
  const target = (): Language => (props.lang() === "zh" ? "en" : "zh");
  const name = () => LANGUAGE_NAMES[target()];
  return (
    <button
      type="button"
      class={props.class}
      data-language={target()}
      title={props.t("switchTo", { name: name() })}
      aria-label={props.t("switchTo", { name: name() })}
      onClick={() => props.onChange(target())}
    >
      <Languages size={16} aria-hidden="true" />
      <span class="label" lang={LANGUAGE_TAGS[target()]}>{name()}</span>
    </button>
  );
}
