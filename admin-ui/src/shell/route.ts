import type { Route } from "../shared";

export const ROUTES: readonly Route[] = ["overview", "live", "connections", "logs", "users", "config", "service"];

export function parseRoute(hash: string): Route {
  const key = hash.replace(/^#\/?/, "").split(/[?/]/)[0];
  return ROUTES.find((route) => route === key) ?? "overview";
}

export const hashOf = (route: Route) => `#/${route}`;

// Rewrites odd addresses (#users, #/users?email=…, #/nope) to the plain route without adding history.
export function canonicalizeHash(route: Route) {
  if (location.hash === hashOf(route)) return;
  try {
    history.replaceState(history.state, "", location.pathname + location.search + hashOf(route));
  } catch {
    // Ignore: the route is still tracked in memory.
  }
}
