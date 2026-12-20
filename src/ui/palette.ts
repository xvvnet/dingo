// Dingo's brand and data colors as plain data: no imports, so a page, a canvas or a theme can take a color without
// taking another page's theme (and the runtime that comes with it) along.

/** Dingo's ember: three stops from deep orange to amber, and the cold blue that marks upload. */
export const EMBER = { deep: "#FF5A36", mid: "#FF8A3D", light: "#FFC25E" } as const;
export const COLD = "#8FDCFF";

/** The dark glass's inks and lines (the desktop's overview, settings and login, and the phone's live card). */
export const GLASS = {
  surface: "rgba(30,27,31,0.74)",
  ink: "rgba(255,255,255,0.92)",
  muted: "rgba(235,235,245,0.56)",
  faint: "rgba(235,235,245,0.34)",
  line: "rgba(255,255,255,0.10)",
  well: "rgba(255,255,255,0.07)",
} as const;

/**
 * What a chart's series mean, in each appearance: download (ember), upload (cold blue) and a connection still open
 * (a blue that reads on either card). These are data colors, not surface colors: a page takes its surfaces, ink and
 * brand from its own palette and the series from here, so neither has to know the other.
 */
export const SERIES = {
  down: { light: "#E8461F", dark: EMBER.mid },
  up: { light: "#0A6FD6", dark: COLD },
  live: { light: "#2F6DA8", dark: COLD },
} as const;
