import { setTheme } from "nsh";

import { COLD, EMBER, GLASS, GLASS_LIGHT, PAPER, PAPER_DARK } from "./palette";
import { THEME } from "./tokens";

// The colors are plain data in `./palette` and typed tokens in `./tokens`, both read from `theme.json`; they stay
// exported from here for the pages that import them from the theme.
export { COLD, EMBER, GLASS, GLASS_LIGHT, PAPER, PAPER_DARK };

/**
 * Lays Dingo's theme over the adaptive system appearance: focus rings and NSH's own controls follow it, in the light
 * and in the dark, and change with the system's appearance while the app runs. `nsh.json`'s `"theme"` is the same
 * declaration, so this is a repeat that changes nothing; it stays for the entry points that call it.
 */
export function applyTheme(): void {
  try {
    setTheme(THEME);
  } catch (error) {
    console.warn("Dingo theme was not applied", error);
  }
}
