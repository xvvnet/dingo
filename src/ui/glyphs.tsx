import { Image } from "nsh";
import mark from "../assets/dingo-mark.svg";

/**
 * Dingo's mark: the app icon's ember tile carrying the head, its eyes cut through to the tile (`src/assets/dingo-mark.svg`,
 * the tile of `assets/dingo.svg`). One SVG drawn by the same renderer everywhere, so the tile's rounded outline is the same
 * on every platform and fills the view exactly, with nothing clipped at its edges.
 */
export function DingoMark(props: { size: number; testID?: string }) {
  return (
    <Image
      testID={props.testID}
      src={mark}
      accessibilityElementsHidden
      importantForAccessibility="no-hide-descendants"
      style={{ width: props.size, height: props.size, flexShrink: 0 }}
    />
  );
}
