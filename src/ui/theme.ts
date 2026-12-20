import { setTheme } from "nsh";

import { COLD, EMBER, GLASS, SERIES } from "./palette";

// The colors are plain data in `./palette`; they stay exported from here for the pages that import them from the theme.
export { COLD, EMBER, GLASS };

/** The main window's two surfaces: dark glass (overview, settings, login) and the light flow page. */
export const PAPER = {
  surface: "rgba(251,250,248,0.97)",
  ink: "#1d1d1f",
  muted: "rgba(60,60,67,0.62)",
  line: "rgba(0,0,0,0.09)",
} as const;

/** Lays the ember over the adaptive system theme: focus rings and NSH's own controls follow it. */
export function applyTheme(): void {
  try {
    setTheme({
      cssVars: {
        light: { primary: SERIES.down.light, "primary-foreground": "#FFFFFF", ring: EMBER.deep },
        dark: { primary: EMBER.deep, "primary-foreground": "#FFFFFF", ring: EMBER.deep },
      },
    });
  } catch (error) {
    console.warn("Dingo theme was not applied", error);
  }
}
