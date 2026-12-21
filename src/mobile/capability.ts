// What this phone or tablet's host can do, asked in one place. The same bundle runs on iOS and Android: a page
// never branches on the host app's identity, only on the platform (`isAndroid`) and on a capability the host
// switched on in `host.params` before it started the app.

import { host, platform } from "nsh";

/** The Android client (a phone or a tablet): its system back button, its in-app updates, its own permission wording. */
export function isAndroid(): boolean {
  return platform.os === "android";
}

/** Whether the host registered the camera scanner (`dingo.qr-scanner`) and says so: iOS and Android hosts both set `qrScanner`. */
export function scannerAvailable(): boolean {
  return (platform.os === "ios" || platform.os === "android") && host.params.qrScanner === true;
}

/**
 * Whether Settings offers in-app updates: on Android, unless the host switched them off with `androidUpdate: false`
 * (a build without the signed feed's public key, or one a store updates). iOS never shows them; the App Store and
 * TestFlight update it.
 */
export function androidUpdatesAvailable(): boolean {
  return platform.os === "android" && host.params.androidUpdate !== false;
}
