// The grouped surface and its titled section: a card clips what is on it to a large corner, a section names a card and
// may footnote it. Rows (`./Row`) go inside a card and divide themselves.

import { Text, View } from "nsh";
import type { JSX, ViewStyle } from "nsh";
import { FONT_SIZE, RADIUS, SPACE } from "../tokens";
import { FILL, inkOf, isMobile, LINE, type Surface } from "./base";

export interface CardProps {
  children: JSX.Element;
  testID?: string;
  /** Where it sits (default `card`): its fill is the system's card, or the glass's or paper's well with a hairline edge. */
  surface?: Surface;
  /** Another fill than the surface's own, such as the live card's (reactive). */
  fill?: () => string;
  /** Inset its content by the card's padding (rows inset themselves, so a card of rows is not). */
  padded?: boolean;
  /** What the card adds to its style. */
  style?: ViewStyle;
  class?: string;
}

/** A card: 28 points round on a phone, 12 on a desktop (where cards are denser), its corner clipping its rows. */
export function Card(props: CardProps) {
  const surface = () => props.surface ?? "card";
  const edge = () => (surface() === "card" ? "" : `border ${LINE[surface()]}`);
  return (
    <View
      testID={props.testID}
      class={`overflow-hidden ${props.fill ? "" : FILL[surface()]} ${edge()} ${props.class ?? ""}`}
      style={{
        backgroundColor: props.fill?.(),
        borderRadius: isMobile() ? RADIUS.card : RADIUS.control,
        padding: props.padded ? SPACE.card : undefined,
        ...props.style,
      }}
    >
      {props.children}
    </View>
  );
}

export interface SectionProps {
  /** The title above the card. */
  title?: string;
  /** A footnote under it; `null` and empty show nothing. */
  footer?: string | null;
  children: JSX.Element;
  /** The section's; its card is `<testID>-card`. */
  testID?: string;
  surface?: Surface;
}

/** A titled card of rows, with an optional footnote, in the muted ink. */
export function Section(props: SectionProps) {
  const surface = () => props.surface ?? "card";
  const inset = () => (isMobile() ? SPACE.card : SPACE.control);
  return (
    <View testID={props.testID} style={{ gap: SPACE.compact }}>
      <If when={props.title}>
        {(title) => (
          <Text role="header" style={{ color: inkOf(surface()).muted, fontSize: isMobile() ? FONT_SIZE.caption : FONT_SIZE.footnote, paddingLeft: inset(), paddingRight: inset() }}>
            {title()}
          </Text>
        )}
      </If>
      <Card testID={props.testID ? `${props.testID}-card` : undefined} surface={surface()}>
        {props.children}
      </Card>
      <If when={props.footer}>
        {(footer) => (
          <Text style={{ color: inkOf(surface()).muted, fontSize: FONT_SIZE.footnote, paddingLeft: inset(), paddingRight: inset() }}>{footer()}</Text>
        )}
      </If>
    </View>
  );
}
