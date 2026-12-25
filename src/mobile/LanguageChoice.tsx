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
import { Icon, Lucide } from "../ui/icons/Icon";
import { colors, RADIUS, SPACE } from "../ui/tokens";
import { ChoiceList, choiceHeight, topLine } from "./ChoiceList";
import { Card, Page } from "./parts";
import { TYPE } from "./theme";

const name = languageName;

/** The round mark of a choice: empty when off, the accent with a drawn check, in the ink the accent's label takes, when on. */
function Dot(props: { id: string; on: boolean }) {
  return (
    <View
      accessibilityElementsHidden
      class="w-[22px] h-[22px] items-center justify-center"
      style={{ borderRadius: RADIUS.pill, borderWidth: 1.5, borderColor: props.on ? colors().accent : colors().faint, backgroundColor: props.on ? colors().accent : "transparent" }}
    >
      <If when={props.on}>
        <Icon icon={Lucide.Check} size={14} strokeWidth={3} color={() => colors().onAccent} testID={`language-dot-${props.id}`} />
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
              class="flex-1 flex-row items-center justify-center active:opacity-70"
              style={{
                minHeight: choiceHeight(),
                gap: SPACE.compact,
                paddingLeft: SPACE.control,
                paddingRight: SPACE.control,
                borderRadius: RADIUS.control,
                borderWidth: 1.5,
                borderColor: on() ? colors().accent : "transparent",
                backgroundColor: on() ? colors().accentSoft : colors().fill,
              }}
            >
              <Dot id={id()} on={on()} />
              <Text class={`${TYPE.value} line-clamp-1 text-foreground ${on() ? "font-semibold" : ""}`}>
                {name(id())}
              </Text>
            </Radio>
          ) : (
            <Radio
              testID={`language-picker-${id()}`}
              accessibilityLabel={name(id())}
              checked={on()}
              onChange={pick(id())}
              class="flex-row items-center active:opacity-70"
              style={{ minHeight: choiceHeight(), gap: SPACE.control, paddingLeft: SPACE.card }}
            >
              <Dot id={id()} on={on()} />
              <View class="flex-1 min-w-0 justify-center border-border" style={{ minHeight: choiceHeight(), paddingRight: SPACE.card, ...topLine(id() !== LANGUAGE_PREFERENCES[0]) }}>
                <Text class={`${TYPE.body} text-foreground ${on() ? "font-semibold" : ""}`}>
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
      <If when={props.inCard || cells()} else={<Card>{group()}</Card>}>
        {group()}
      </If>
    </View>
  );
}

/** The page the settings row opens: one row for each choice, the checked one with a check on the right. */
export function LanguagePage() {
  return (
    <Page testID="mobile-language">
      <ChoiceList
        testID="language-picker"
        checkTestID="language-check"
        label={t("lang.label")}
        options={LANGUAGE_PREFERENCES}
        name={name}
        value={languagePreference()}
        onChange={(id) => void setLanguagePreference(id)}
      />
    </Page>
  );
}
