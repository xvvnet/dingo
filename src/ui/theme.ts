import { setTheme } from "nsh";

/** Dingo's ember: three stops from deep orange to amber, and the cold blue that marks upload. */
export const EMBER = { deep: "#FF5A36", mid: "#FF8A3D", light: "#FFC25E" } as const;
export const COLD = "#8FDCFF";

/** The main window's two surfaces: dark glass (overview, settings, login) and the light flow page. */
export const GLASS = {
  surface: "rgba(30,27,31,0.74)",
  ink: "rgba(255,255,255,0.92)",
  muted: "rgba(235,235,245,0.56)",
  faint: "rgba(235,235,245,0.34)",
  line: "rgba(255,255,255,0.10)",
  well: "rgba(255,255,255,0.07)",
} as const;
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
        light: { primary: "#E8461F", "primary-foreground": "#FFFFFF", ring: EMBER.deep },
        dark: { primary: EMBER.deep, "primary-foreground": "#FFFFFF", ring: EMBER.deep },
      },
    });
  } catch (error) {
    console.warn("Dingo theme was not applied", error);
  }
}
