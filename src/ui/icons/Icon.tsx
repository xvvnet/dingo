// The app's one icon component, over one family: Lucide (./lucide.ts). Icons are drawn, never typed: no `›`, `↗` or
// emoji standing in for one. Its props are nsh-icon's `<Icon>` (`icon`, `size`, `strokeWidth`, `label`), so moving to
// that nshm later changes the import, not the call sites; the color is given (`color`), as an image takes no text
// color from around it.

import { Image } from "nsh";
import type { ViewStyle } from "nsh";

export * as Lucide from "./lucide";

/** The SVG document a `data:image/svg+xml,` URI carries (percent-encoded, as Lucide's constants are). */
export function svgMarkup(icon: string): string {
  const comma = icon.indexOf(",");
  if (!/^data:image\/svg\+xml[;,]/i.test(icon) || comma < 0) throw new Error("not an SVG data: URI");
  const body = icon.slice(comma + 1);
  return /;base64,/i.test(icon.slice(0, comma + 1)) ? atob(body) : decodeURIComponent(body);
}

/** `icon` drawn with lines `width` wide, in its own units (Lucide's are 2 of 24); `icon` itself when it has no stroke. */
export function withStrokeWidth(icon: string, width: number): string {
  const markup = svgMarkup(icon);
  if (!/stroke-width='[^']*'/.test(markup)) return icon;
  return `data:image/svg+xml,${encodeURIComponent(markup.replace(/stroke-width='[^']*'/, `stroke-width='${width}'`))}`;
}

/**
 * An icon: `icon` is a constant of `Lucide` (or any SVG `data:` URI drawn with `currentColor`), shown at `size` points
 * in `color` (tinting its lines). With a `label` screen readers read it as an image of that name; without one it is
 * decorative and hidden from them, as an icon beside a text that already says the same should be.
 */
export function Icon(props: {
  icon: string;
  size?: number;
  color?: string | (() => string);
  strokeWidth?: number;
  label?: string;
  testID?: string;
  style?: ViewStyle;
}) {
  const size = () => props.size ?? 16;
  const color = () => (typeof props.color === "function" ? props.color() : props.color);
  const src = () => (props.strokeWidth === undefined ? props.icon : withStrokeWidth(props.icon, props.strokeWidth));
  return (
    <Image
      testID={props.testID}
      src={src()}
      role="image"
      accessible={props.label !== undefined}
      accessibilityLabel={props.label}
      accessibilityElementsHidden={props.label === undefined}
      importantForAccessibility={props.label === undefined ? "no-hide-descendants" : "auto"}
      style={{ width: size(), height: size(), flexShrink: 0, tintColor: color(), ...props.style }}
    />
  );
}
