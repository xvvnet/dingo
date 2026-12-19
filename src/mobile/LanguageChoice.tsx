// The language control on a phone: follow the system, 简体中文 or English, applied at once and kept.
// A native radio group: each choice says its state to screen readers (checked) and shows it with a filled dot,
// a check and an accent edge, not by tint alone. Three equal cells where there is room; a list of rows on a
// narrow window or with large text, so a label never has to squeeze.

import { fontScale, Text, View, windowSize } from "nsh";
import { Radio, RadioGroup } from "nsh/base";
import { t } from "nsh/i18n";
import { LANGUAGE_PREFERENCES, languagePreference, setLanguagePreference, type LanguagePreference } from "../language";
import { palette } from "./theme";

/** Each choice by name; the two languages are written in themselves, so they can be found from the wrong one. */
function name(pref: LanguagePreference): string {
  return pref === "system" ? t("lang.system") : pref === "zh" ? t("lang.zh") : t("lang.en");
}

/** The round mark of a choice: empty when off, the accent with a check when on. */
function Dot(props: { on: boolean }) {
  return (
    <View
      accessibilityElementsHidden
      class="w-[22px] h-[22px] rounded-full items-center justify-center"
      style={{ borderWidth: 1.5, borderColor: props.on ? palette().accent : palette().faint, backgroundColor: props.on ? palette().accent : "transparent" }}
    >
      <If when={props.on}>
        <Text class="text-[13px] font-bold text-white" style={{ lineHeight: 16 }}>
          ✓
        </Text>
      </If>
    </View>
  );
}

/** `inCard`: it already sits on a card (a settings section), so it draws none of its own. */
export function LanguageChoice(props: { inCard?: boolean }) {
  const cells = () => windowSize().width >= 480 && fontScale() <= 1.3;
  const pick = (id: LanguagePreference) => (e: { checked: boolean }) => {
    if (e.checked) void setLanguagePreference(id);
  };

  const group = () => (
    <RadioGroup
      testID="language-picker"
      axis={cells() ? "horizontal" : "vertical"}
      accessibilityLabel={t("lang.label")}
      class={cells() ? `flex-row gap-2 ${props.inCard ? "p-3" : ""}` : ""}
    >
      <Each of={LANGUAGE_PREFERENCES}>
        {(id) => {
          const on = () => languagePreference() === id();
          return cells() ? (
            <Radio
              testID={`language-picker-${id()}`}
              accessibilityLabel={name(id())}
              checked={on()}
              onChange={pick(id())}
              class="flex-1 min-h-[44px] px-3 rounded-[10px] flex-row items-center justify-center gap-2 active:opacity-70"
              style={{ borderWidth: 1.5, borderColor: on() ? palette().accent : "transparent", backgroundColor: on() ? "rgba(255,90,54,0.10)" : palette().fill }}
            >
              <Dot on={on()} />
              <Text class={`text-[15px] line-clamp-1 ${on() ? "font-semibold" : ""}`} style={{ color: palette().ink }}>
                {name(id())}
              </Text>
            </Radio>
          ) : (
            <Radio
              testID={`language-picker-${id()}`}
              accessibilityLabel={name(id())}
              checked={on()}
              onChange={pick(id())}
              class="min-h-[48px] pl-4 flex-row items-center gap-3 active:opacity-70"
            >
              <Dot on={on()} />
              <View
                class="flex-1 min-w-0 min-h-[48px] justify-center pr-4"
                style={{ borderTopWidth: id() === LANGUAGE_PREFERENCES[0] ? 0 : 0.5, borderColor: palette().line }}
              >
                <Text class={`text-[16px] ${on() ? "font-semibold" : ""}`} style={{ color: palette().ink }}>
                  {name(id())}
                </Text>
              </View>
            </Radio>
          );
        }}
      </Each>
    </RadioGroup>
  );

  return (
    <View class="w-full">
      <If when={props.inCard || cells()} else={<View class="rounded-[12px] overflow-hidden" style={{ backgroundColor: palette().card }}>{group()}</View>}>
        {group()}
      </If>
    </View>
  );
}
