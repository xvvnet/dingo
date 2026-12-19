// What the mobile pages share: the tab shown, the pages pushed over each tab, and a setup link waiting to be
// looked at (opened from the system or scanned). A link only fills in the fields: nothing is saved or sent
// until the user confirms it, on the login page or on the change-service page.

import { signal } from "nsh";
import { createNavStack } from "nsh/base";
import type { Candidate } from "./service";

export type TabId = "overview" | "flow" | "settings";
export const TABS: readonly TabId[] = ["overview", "flow", "settings"];

export type OverviewRoute = { page: "home" };
export type FlowRoute = { page: "home" } | { page: "day"; year: number; month: number; day: number } | { page: "connections" };
export type SettingsRoute = { page: "home" } | { page: "service" } | { page: "language" };

export const tab = signal<TabId>("overview");

/**
 * How much of the bottom of the tabs' pages the floating tab bar covers, in points: its height as it is laid out
 * now (the system's own, with the home indicator's room, whatever the window and the text size make of it).
 * Every page adds it to the end of its content, so the last row scrolls clear of the glass; 0 where no bar floats
 * (the login page, a platform whose tabs are drawn in the flow by the app).
 */
export const tabBarInset = signal(0);

export const stacks = {
  overview: createNavStack<OverviewRoute>([{ page: "home" }]),
  flow: createNavStack<FlowRoute>([{ page: "home" }]),
  settings: createNavStack<SettingsRoute>([{ page: "home" }]),
};

/** A setup link's service, or why it was refused, waiting for the page that shows it. */
export type Offer = { server: Candidate } | { problem: () => string };

/** The newest offer; `seq` tells a page that one arrived, even the same twice. */
export const offer = signal<{ seq: number; value: Offer } | null>(null);
let seq = 0;

let taken = 0;

export function putOffer(value: Offer): void {
  seq += 1;
  offer.set({ seq, value });
}

/** The offer not yet shown, taken by the page that shows it (reactive: an effect reading it runs for each new one). */
export function takeOffer(): Offer | null {
  const o = offer();
  if (!o || o.seq <= taken) return null;
  taken = o.seq;
  return o.value;
}

/** Back to the first page of every tab, at the overview: after signing out, the next sign-in starts clean. */
export function resetNavigation(): void {
  tab.set("overview");
  stacks.overview.popToRoot();
  stacks.flow.popToRoot();
  stacks.settings.popToRoot();
}
