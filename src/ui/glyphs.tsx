import { Canvas, Path2D } from "nsh";
import { EMBER } from "./palette";

/** The dingo head: two upright ears over a tapered muzzle, on a 24-point grid. */
const HEAD = "M4.5 3.5 L9.6 8.2 L14.4 8.2 L19.5 3.5 L19.5 11.6 C19.5 15.6 16.1 18.9 12 21 C7.9 18.9 4.5 15.6 4.5 11.6 Z";

/** Dingo's mark: an ember tile carrying the head, its eyes cut out in the tile's color. */
export function DingoMark(props: { size: number }) {
  return (
    <Canvas
      accessibilityElementsHidden
      style={{ width: props.size, height: props.size }}
      draw={(cx, size) => {
        const s = size.width;
        const r = s * 0.28;
        cx.clearRect(0, 0, s, size.height);
        const tile = cx.createLinearGradient(s * 0.25, 0, s * 0.75, s);
        tile.addColorStop(0, EMBER.light);
        tile.addColorStop(0.45, EMBER.mid);
        tile.addColorStop(1, EMBER.deep);
        cx.beginPath();
        cx.moveTo(r, 0);
        cx.arcTo(s, 0, s, s, r);
        cx.arcTo(s, s, 0, s, r);
        cx.arcTo(0, s, 0, 0, r);
        cx.arcTo(0, 0, s, 0, r);
        cx.closePath();
        cx.fillStyle = tile;
        cx.fill();
        cx.save();
        const k = (s * 0.66) / 24;
        cx.translate(s * 0.17, s * 0.17);
        cx.scale(k, k);
        cx.fillStyle = "#FFFFFF";
        cx.fill(new Path2D(HEAD));
        cx.fillStyle = EMBER.mid;
        cx.beginPath();
        cx.ellipse(9.3, 12.4, 1.3, 1.55, 0, 0, Math.PI * 2);
        cx.ellipse(14.7, 12.4, 1.3, 1.55, 0, 0, Math.PI * 2);
        cx.fill();
        cx.restore();
      }}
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
