// What differs between the Mac and the Windows client, in one place. Everything else is shared.

import { platform } from "nsh";

const IS_MAC = platform.os === "macos";

/** The Windows client: app-drawn caption buttons, a notification-area icon, closing to the tray, no desktop month. */
export const IS_WINDOWS = platform.os === "windows";

/** A shortcut as the platform writes it (`key` follows the command key): `⌘,` on the Mac, `Ctrl+,` elsewhere. */
export function shortcutLabel(key: string, mac = IS_MAC): string {
  return mac ? `⌘${key}` : `Ctrl+${key}`;
}
