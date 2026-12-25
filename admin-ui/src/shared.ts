import type { Accessor } from "solid-js";
import type { AdminApi } from "./api/client";
import type { User } from "./api/types";

export type Route = "overview" | "live" | "connections" | "logs" | "users" | "config" | "service";
export type Language = "zh" | "en";

export interface PageProps {
  api: AdminApi;
  lang: Accessor<Language>;
  users: Accessor<User[]>;
  active: Accessor<boolean>;
  params: Accessor<Record<string, string>>;
  refreshUsers(): Promise<void>;
  notify(message: string, kind?: "success" | "error"): void;
  go(route: Route, params?: Record<string, string>): void;
}
