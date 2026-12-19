// The language control on a phone: follow the system, 简体中文 or English, applied at once and kept.
// The sign-in page shows it in place (`LanguageChoice`); settings has one row with the current choice on its right
// that opens a page of its own (`LanguagePage`), which lists whatever languages `language.ts` has.
// A native radio group: each choice says its state to screen readers (checked) and shows it with a filled dot,
// a check and an accent edge, not by tint alone. Three equal cells where there is room; a list of rows on a
// narrow window or with large text, so a label never has to squeeze.

import { fontScale, Text, View, windowSize } from "nsh";
import { Radio, RadioGroup } from "nsh/base";
import { t } from "nsh/i18n";
import { LANGUAGE_PREFERENCES, languageName, languagePreference, setLanguagePreference, type LanguagePreference } from "../language";
import { Page } from "./parts";
import { palette, RADIUS, SPACE } from "./theme";

const name = languageName;

/** The round mark of a choice: empty when off, the accent with a check when on. */
function Dot(props: { on: boolean }) {
  return (
    <View
      accessibilityElementsHidden
      class="w-[22px] h-[22px] items-center justify-center"
      style={{ borderRadius: RADIUS.pill, borderWidth: 1.5, borderColor: props.on ? palette().accent : palette().faint, backgroundColor: props.on ? palette().accent : "transparent" }}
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
      class={cells() ? "flex-row" : ""}
      style={cells() ? { gap: SPACE.compact, padding: props.inCard ? SPACE.card : 0 } : undefined}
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
              class="flex-1 min-h-[44px] flex-row items-center justify-center active:opacity-70"
              style={{
                gap: SPACE.compact,
                paddingLeft: SPACE.control,
                paddingRight: SPACE.control,
                borderRadius: RADIUS.control,
                borderWidth: 1.5,
                borderColor: on() ? palette().accent : "transparent",
                backgroundColor: on() ? "rgba(255,90,54,0.10)" : palette().fill,
              }}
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
              class="min-h-[48px] flex-row items-center active:opacity-70"
              style={{ gap: SPACE.control, paddingLeft: SPACE.card }}
            >
              <Dot on={on()} />
              <View
                class="flex-1 min-w-0 min-h-[48px] justify-center"
                style={{ paddingRight: SPACE.card, borderTopWidth: id() === LANGUAGE_PREFERENCES[0] ? 0 : 0.5, borderColor: palette().line }}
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
      <If when={props.inCard || cells()} else={<View class="overflow-hidden" style={{ backgroundColor: palette().card, borderRadius: RADIUS.card }}>{group()}</View>}>
        {group()}
      </If>
    </View>
  );
}

/** The page the settings row opens: one row for each choice, the checked one with a check on the right. */
export function LanguagePage() {
  const pick = (id: LanguagePreference) => (e: { checked: boolean }) => {
    if (e.checked) void setLanguagePreference(id);
  };
  return (
    <Page testID="mobile-language">
      <View class="overflow-hidden" style={{ backgroundColor: palette().card, borderRadius: RADIUS.card }}>
        <RadioGroup testID="language-picker" axis="vertical" accessibilityLabel={t("lang.label")}>
          <Each of={LANGUAGE_PREFERENCES}>
            {(id) => {
              const on = () => languagePreference() === id();
              return (
                <Radio
                  testID={`language-picker-${id()}`}
                  accessibilityLabel={name(id())}
                  checked={on()}
                  onChange={pick(id())}
                  class="min-h-[48px] active:opacity-70"
                  style={{ paddingLeft: SPACE.card }}
                >
                  <View
                    class="flex-row items-center min-h-[48px]"
                    style={{ gap: SPACE.control, paddingRight: SPACE.card, borderTopWidth: id() === LANGUAGE_PREFERENCES[0] ? 0 : 0.5, borderColor: palette().line }}
                  >
                    <Text class="flex-1 min-w-0 text-[16px]" style={{ color: palette().ink }}>
                      {name(id())}
                    </Text>
                    <If when={on()}>
                      <Text accessibilityElementsHidden class="text-[17px] font-semibold" style={{ color: palette().accent }}>
                        ✓
                      </Text>
                    </If>
                  </View>
                </Radio>
              );
            }}
          </Each>
        </RadioGroup>
      </View>
    </Page>
  );
}
