// `nsh test`: the shared Lucide icon component (src/ui/icons): its data URIs, the SVG documents the system's tab bar
// takes, and stroke widths.

import { describe, expect, test } from "nsh/test";
import { Lucide, svgMarkup, withStrokeWidth } from "./src/ui/icons/Icon";

describe("Lucide icons", () => {
  test("every icon is an SVG data URI drawn with currentColor on the 24-point grid", () => {
    const names = Object.keys(Lucide);
    expect(names.sort()).toEqual(["Activity", "ArrowDown", "ArrowLeft", "ArrowUp", "ArrowUpRight", "Check", "ChevronRight", "Copy", "Gauge", "Grid3x3", "Minus", "ScanQrCode", "Settings", "Square", "Workflow", "X"]);
    for (const icon of Object.values(Lucide) as string[]) {
      expect(icon.startsWith("data:image/svg+xml,")).toBe(true);
      const svg = svgMarkup(icon);
      expect(svg.startsWith("<svg xmlns='http://www.w3.org/2000/svg'")).toBe(true);
      expect(svg.endsWith("</svg>")).toBe(true);
      expect(svg).toContain("viewBox='0 0 24 24'");
      expect(svg).toContain("stroke='currentColor'");
    }
  });

  test("svgMarkup decodes percent-encoded and base64 URIs and refuses anything else", () => {
    expect(svgMarkup(Lucide.ArrowUpRight)).toContain("<path d='M7 7h10v10'/><path d='M7 17 17 7'/>");
    const markup = "<svg xmlns='http://www.w3.org/2000/svg'/>";
    expect(svgMarkup(`data:image/svg+xml;base64,${btoa(markup)}`)).toBe(markup);
    expect(() => svgMarkup("asset:/src/assets/dingo-mark.svg")).toThrow();
    expect(() => svgMarkup("data:image/png;base64,AAAA")).toThrow();
  });

  test("withStrokeWidth changes only the line width", () => {
    const thin = withStrokeWidth(Lucide.Gauge, 1.5);
    expect(svgMarkup(thin)).toBe(svgMarkup(Lucide.Gauge).replace("stroke-width='2'", "stroke-width='1.5'"));
    const plain = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'/%3E";
    expect(withStrokeWidth(plain, 3)).toBe(plain);
  });
});
