// The list a settings row opens for a single choice: a native radio group on one card, the checked row with a check on
// its right.

import { Text, View } from "nsh";
import { Radio, RadioGroup } from "nsh/base";
import { touchMin } from "../ui/controls/base";
import { Icon, Lucide } from "../ui/icons/Icon";
import { colors, HAIRLINE, SPACE, TOUCH } from "../ui/tokens";
import { Card } from "./parts";
import { TYPE } from "./theme";

/** The least height of a choice: a row's (44 on iOS, 48 on Android), which a larger text size only grows. */
export const choiceHeight = () => Math.max(TOUCH.min, touchMin());

/** The hairline above a choice that follows another: the divider is the choice's own top edge. */
export const topLine = (on: boolean) => ({ borderTopWidth: on ? HAIRLINE : 0 });

export function ChoiceList<T extends string>(props: {
  /** The group's test id; each choice's is `<testID>-<id>`. */
  testID: string;
  /** The check mark's test id is `<checkTestID>-<id>`. */
  checkTestID: string;
  label: string;
  options: readonly T[];
  name: (id: T) => string;
  value: T | null;
  onChange: (next: T) => void;
  disabled?: boolean;
}) {
  return (
    <Card>
      <RadioGroup testID={props.testID} axis="vertical" accessibilityLabel={props.label}>
        <Each of={props.options}>
          {(id) => {
            const on = () => props.value === id();
            return (
              <Radio
                testID={`${props.testID}-${id()}`}
                accessibilityLabel={props.name(id())}
                checked={on()}
                disabled={props.disabled}
                onChange={(e: { checked: boolean }) => {
                  if (e.checked) props.onChange(id());
                }}
                class="active:opacity-70"
                style={{ minHeight: choiceHeight(), paddingLeft: SPACE.card }}
              >
                <View class="flex-row items-center border-border" style={{ minHeight: choiceHeight(), gap: SPACE.control, paddingRight: SPACE.card, ...topLine(id() !== props.options[0]) }}>
                  <Text class={`flex-1 min-w-0 ${TYPE.body} text-foreground`}>
                    {props.name(id())}
                  </Text>
                  <If when={on()}>
                    <Icon icon={Lucide.Check} size={20} strokeWidth={2.4} color={() => colors().accent} testID={`${props.checkTestID}-${id()}`} />
                  </If>
                </View>
              </Radio>
            );
          }}
        </Each>
      </RadioGroup>
    </Card>
  );
}
