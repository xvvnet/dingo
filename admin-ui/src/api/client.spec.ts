import { afterEach, expect, it, vi } from "vitest";
import { AdminApi } from "./client";

afterEach(() => vi.unstubAllGlobals());

it("uses the current language and the same-origin Admin API for writes", async () => {
  let language: "en" | "zh" = "en";
  const api = new AdminApi("test", () => language, vi.fn());
  const fetch = vi.fn().mockResolvedValue(Response.json({ ok: true }));
  vi.stubGlobal("fetch", fetch);
  language = "zh";
  await api.request("PUT", "/config", { version: 4 });
  expect(fetch).toHaveBeenCalledWith("/admin/api/config", expect.objectContaining({
    method: "PUT",
    headers: expect.objectContaining({
      "Accept-Language": "zh-CN",
      Authorization: "Bearer test",
      "Content-Type": "application/json",
    }),
    cache: "no-store",
    redirect: "error",
    body: JSON.stringify({ version: 4 }),
  }));
});

it("preserves server errors for the editor's conflict handling", async () => {
  const api = new AdminApi("test", () => "en", vi.fn());
  const data = { error: "Version conflict" };
  vi.stubGlobal("fetch", async () => Response.json(data, { status: 409 }));
  await expect(api.request("PUT", "/config", {})).rejects.toMatchObject({
    status: 409, message: data.error, data,
  });
});

it("invalidates a session only once, even with multiple 401s in flight", async () => {
  const expire = vi.fn();
  const api = new AdminApi("test", () => "en", expire);
  vi.stubGlobal("fetch", async () => new Response(null, { status: 401 }));
  const replies = await Promise.allSettled([api.get("/users"), api.get("/stats")]);
  expect(replies.every(reply => reply.status === "rejected")).toBe(true);
  expect(expire).toHaveBeenCalledTimes(1);
});

it("discards late responses after logout or page cancellation", async () => {
  const expire = vi.fn();
  const api = new AdminApi("test", () => "en", expire);
  const fetch = vi.fn(async () => new Response(null, { status: 401 }));
  vi.stubGlobal("fetch", fetch);
  const controller = new AbortController();
  const live = api.get("/live", controller.signal);
  controller.abort();
  await expect(live).rejects.toMatchObject({ name: "AbortError" });
  const stats = api.get("/stats");
  api.close();
  await expect(stats).rejects.toMatchObject({ name: "AbortError" });
  await expect(api.get("/users")).rejects.toMatchObject({ name: "AbortError" });
  expect(expire).not.toHaveBeenCalled();
  expect(fetch).toHaveBeenCalledTimes(2);
});

it("rejects an HTML fallback page instead of accepting it as a successful login", async () => {
  vi.stubGlobal("fetch", async () => new Response("<!doctype html>"));
  const api = new AdminApi("test", () => "en", vi.fn());
  await expect(api.get("/users")).rejects.toMatchObject({ name: "ApiError", status: 200 });
});
