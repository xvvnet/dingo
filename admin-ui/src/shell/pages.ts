import type { Component } from "solid-js";
import type { PageProps, Route } from "../shared";

// The browser caches each module. Views are mounted only on first navigation.
export const PAGES: Record<Route, () => Promise<Component<PageProps>>> = {
  overview: () => import("../traffic").then(module => module.Overview),
  live: () => import("../traffic").then(module => module.Live),
  connections: () => import("../traffic").then(module => module.Connections),
  logs: () => import("../diagnostics/Logs").then(module => module.Logs),
  users: () => import("../management/Users").then(module => module.Users),
  service: () => import("../management/Service").then(module => module.Service),
  config: () => import("../config/Config").then(module => module.Config),
};
