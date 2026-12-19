// The phone and tablet palette: the system's grouped surfaces in light and dark, carrying Dingo's ember.
// The live card stays on the desktop's dark glass in both appearances, so the waveform reads as it does there.

import { colorScheme, computed, horizontalSizeClass, windowSize } from "nsh";
import { EMBER } from "../ui/theme";

export { COLD, EMBER, GLASS } from "../ui/theme";

const LIGHT = {
  page: "#F2F2F7",
  card: "#FFFFFF",
  ink: "#1D1D1F",
  muted: "rgba(60,60,67,0.62)",
  faint: "rgba(60,60,67,0.32)",
  line: "rgba(60,60,67,0.18)",
  fill: "rgba(118,118,128,0.12)",
  accent: "#E8461F",
  danger: "#D70015",
  good: "#248A3D",
  /** The live card: the desktop's glass, made opaque over a light page. */
  live: "#221E22",
} as const;

const DARK = {
  page: "#000000",
  card: "#1C1C1E",
  ink: "rgba(255,255,255,0.92)",
  muted: "rgba(235,235,245,0.6)",
  faint: "rgba(235,235,245,0.3)",
  line: "rgba(84,84,88,0.6)",
  fill: "rgba(118,118,128,0.24)",
  accent: EMBER.deep,
  danger: "#FF6961",
  good: "#30D158",
  live: "#1E1B1F",
} as const;

export type Palette = { readonly [K in keyof typeof LIGHT]: string };

/** The colors of the appearance shown (reactive). */
export const palette = computed<Palette>(() => (colorScheme() === "dark" ? DARK : LIGHT));

/** A tablet-wide window (iPad, not split narrow): two columns where they help (reactive). */
export const wide = computed(() => horizontalSizeClass() === "regular" && windowSize().width >= 700);

/** The widest a column of cards grows to, so lines stay readable on an iPad. */
export const MAX_COLUMN = 640;
