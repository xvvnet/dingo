import { batch, createSignal, type Accessor } from "solid-js";
import { AdminApi, ApiError } from "../api/client";
import type { User } from "../api/types";
import type { MessageKey, Translator } from "../i18n";
import type { Language } from "../shared";
import { clearHash, clearSessionStorage, readToken, writeToken } from "./storage";

export type Stage = "boot" | "bootError" | "login" | "ready";
export type Notice = { key: MessageKey } | { text: string };

interface Options {
  lang: Accessor<Language>;
  t: Translator;
  notify(message: string, kind: "success" | "error"): void;
  /** Called whenever a session ends, so the host can drop toasts and the like. */
  onEnd(): void;
}

const isAbort = (error: unknown) => error instanceof DOMException && error.name === "AbortError";

/**
 * Owns the admin token, its API client and the shared user list.
 *
 * The shell is only mounted once `GET /users` has succeeded with the token. Every sign-in
 * attempt, refresh and 401 is tied to the session that started it: when the session ends or
 * is replaced, in-flight work is aborted and whatever it returns afterwards is discarded.
 */
export function createSession({ lang, t, notify, onEnd }: Options) {
  const [stage, setStage] = createSignal<Stage>(readToken() ? "boot" : "login");
  const [api, setApi] = createSignal<AdminApi | null>(null);
  const [users, setUsers] = createSignal<User[]>([]);
  const [notice, setNotice] = createSignal<Notice | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [bootError, setBootError] = createSignal("");

  let generation = 0; // bumps on every sign-in attempt and on every session end
  let candidate: AdminApi | null = null; // client of an attempt that has not validated yet
  let refreshes = 0; // orders user-list refreshes within one session

  function parseUsers(data: unknown): User[] {
    const list = (data as { users?: unknown } | null)?.users;
    if (!Array.isArray(list)) throw new ApiError(t("invalidResponse"));
    return list
      .filter((user): user is User => !!user && typeof user === "object" && typeof (user as User).email === "string")
      .map((user) => ({
        email: user.email,
        disabled: !!user.disabled,
        revision: Number(user.revision) || 0,
        createdAt: Number(user.createdAt) || 0,
      }));
  }

  function makeApi(token: string) {
    const client: AdminApi = new AdminApi(token, lang, () => {
      // Only a signed-in session can expire; a rejected sign-in attempt reports its own error.
      if (api() === client) end({ key: "sessionExpired" });
    });
    return client;
  }

  /** Validates `token` against /users and mounts the app only on success. */
  async function authenticate(token: string, from: "login" | "boot") {
    const attempt = ++generation;
    candidate?.close();
    const client = (candidate = makeApi(token));
    batch(() => {
      setBusy(true);
      setNotice(null);
      setBootError("");
      if (from === "boot") setStage("boot");
    });
    try {
      const list = parseUsers(await client.get("/users"));
      if (attempt !== generation) return client.close();
      candidate = null;
      writeToken(token);
      batch(() => {
        refreshes++;
        setUsers(list);
        setApi(client);
        setStage("ready");
        setBusy(false);
      });
    } catch (error) {
      if (attempt !== generation || isAbort(error)) return client.close();
      candidate = null;
      client.close();
      const message = error instanceof Error && error.message ? error.message : t("failed");
      batch(() => {
        setBusy(false);
        if (error instanceof ApiError && error.status === 401) {
          clearSessionStorage();
          setNotice(from === "boot" ? { key: "sessionExpired" } : { text: message });
          setStage("login");
        } else if (from === "boot") {
          // The token may still be good (server unreachable); let the user retry or sign out.
          setBootError(message);
          setStage("bootError");
        } else {
          setNotice({ text: message });
        }
      });
    }
  }

  function end(reason?: Notice) {
    generation++;
    refreshes++;
    candidate?.close();
    candidate = null;
    api()?.close();
    clearSessionStorage();
    clearHash();
    onEnd();
    batch(() => {
      setApi(null);
      setUsers([]);
      setBusy(false);
      setBootError("");
      setNotice(reason ?? null);
      setStage("login");
    });
  }

  /** Re-reads the user list. Never rejects; a failure is toasted and a stale answer is dropped. */
  async function refreshUsers() {
    const client = api();
    if (!client) return;
    const order = ++refreshes;
    try {
      const list = parseUsers(await client.get("/users"));
      if (api() === client && order === refreshes) setUsers(list);
    } catch (error) {
      if (api() !== client || order !== refreshes || isAbort(error)) return;
      if (error instanceof ApiError && error.status === 401) return;
      notify(error instanceof Error && error.message ? error.message : t("failed"), "error");
    }
  }

  return {
    stage,
    api,
    users,
    notice,
    busy,
    bootError,
    refreshUsers,
    signIn: (token: string) => authenticate(token, "login"),
    retryBoot: () => {
      const saved = readToken();
      if (saved) void authenticate(saved, "boot");
      else end();
    },
    boot: () => {
      const saved = readToken();
      if (saved) void authenticate(saved, "boot");
    },
    signOut: () => end(),
    setNotice,
  };
}
