import { afterEach, expect, it, vi } from "vitest";
import { createTranslator } from "../i18n";
import { TOKEN_KEY } from "../api/client";
import { createSession } from "./session";
import { DRAFT_KEY } from "./storage";

function setup() {
  const storage = new Map<string, string>();
  vi.stubGlobal("sessionStorage", {
    getItem: (key: string) => storage.get(key),
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  });
  const fetch = vi.fn<typeof globalThis.fetch>();
  vi.stubGlobal("fetch", fetch);
  const lang = () => "en" as const;
  const notify = vi.fn();
  const session = createSession({ lang, t: createTranslator(lang), notify, onEnd: vi.fn() });
  return { fetch, storage, session, notify };
}

afterEach(() => vi.unstubAllGlobals());

it("mounts only after validating the user list and clears any draft on expiration", async () => {
  const { fetch, session, storage } = setup();
  fetch.mockResolvedValueOnce(Response.json({}));
  await session.signIn("test");
  expect(session.api()).toBeNull();
  expect(storage.has(TOKEN_KEY)).toBe(false);

  fetch.mockResolvedValueOnce(Response.json({ users: [] }));
  await session.signIn("test");
  expect(session.api()).toBeTruthy();
  storage.set(DRAFT_KEY, "draft");
  fetch.mockResolvedValueOnce(new Response(null, { status: 401 }));
  await session.refreshUsers();
  expect(session.api()).toBeNull();
  expect(session.stage()).toBe("login");
  expect(storage.has(TOKEN_KEY)).toBe(false);
  expect(storage.has(DRAFT_KEY)).toBe(false);
});

it("ignores older user list responses and errors even if they finish last", async () => {
  const { fetch, session, notify } = setup();
  fetch.mockResolvedValueOnce(Response.json({ users: [] }));
  await session.signIn("test");
  let finishStale!: (response: Response) => void;
  let finishError!: (response: Response) => void;
  fetch.mockReturnValueOnce(new Promise(resolve => { finishStale = resolve; }))
    .mockReturnValueOnce(new Promise(resolve => { finishError = resolve; }))
    .mockResolvedValueOnce(Response.json({ users: [{ email: "new@example.org" }] }));
  const first = session.refreshUsers();
  const second = session.refreshUsers();
  await session.refreshUsers();
  finishStale(Response.json({ users: [] }));
  finishError(new Response(null, { status: 500 }));
  await Promise.all([first, second]);
  expect(session.users().map(user => user.email)).toEqual(["new@example.org"]);
  expect(notify).not.toHaveBeenCalled();
});
