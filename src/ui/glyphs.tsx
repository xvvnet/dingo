import { Canvas, Image, Path2D } from "nsh";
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

/** A cog outline on the 24-point grid: eight trapezoid teeth joined along the root into one closed contour. */
function gearOutline(): string {
  const teeth = 8;
  const outer = 9.8;
  const root = 7.4;
  const rad = Math.PI / 180;
  const pt = (r: number, deg: number) => {
    const a = (deg - 90) * rad;
    return `${(12 + r * Math.cos(a)).toFixed(2)} ${(12 + r * Math.sin(a)).toFixed(2)}`;
  };
  const step = 360 / teeth;
  let d = "";
  for (let i = 0; i < teeth; i++) {
    const c = i * step;
    d += `${i === 0 ? "M" : "L"}${pt(root, c - 14)} L${pt(outer, c - 9)} L${pt(outer, c + 9)} L${pt(root, c + 14)} `;
    // Root between teeth, approximated by short chords so the path needs only M/L.
    for (const o of [18, 22.5, 27]) d += `L${pt(root, c + o)} `;
  }
  return `${d}Z`;
}

const ICONS = {
  /** Overview: a pulse. */
  wave: "M2 12 L6 12 L9 5 L14 19 L17 12 L22 12",
  /** Flow: two streams merging into one arrow. */
  flow: "M3 5 L8 5 C13 5 13 12 18 12 L21 12 M3 19 L8 19 C13 19 13 12 18 12 M18 9 L21 12 L18 15",
  back: "M15 5 L8 12 L15 19",
  gear: gearOutline(),
} as const;

/** A stroked line icon on a 24-point grid, in `color` (read reactively by the canvas). */
export function Glyph(props: { name: keyof typeof ICONS; size: number; color: () => string; weight?: number }) {
  return (
    <Canvas
      accessibilityElementsHidden
      style={{ width: props.size, height: props.size }}
      draw={(cx, size) => {
        const k = size.width / 24;
        cx.clearRect(0, 0, size.width, size.height);
        cx.save();
        cx.scale(k, k);
        cx.strokeStyle = props.color();
        cx.lineWidth = props.weight ?? 2;
        cx.lineCap = "round";
        cx.lineJoin = "round";
        cx.stroke(new Path2D(ICONS[props.name]));
        if (props.name === "gear") {
          cx.beginPath();
          cx.arc(12, 12, 3, 0, Math.PI * 2);
          cx.stroke();
        }
        cx.restore();
      }}
    />
  );
}
