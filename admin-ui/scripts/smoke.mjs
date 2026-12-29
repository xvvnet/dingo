// Real-browser smoke test: pnpm --dir admin-ui smoke <path-to-dingo-server>
import { spawn } from "node:child_process";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";

const ROUTES = ["overview", "connections", "users", "config", "service", "live"];
const bin = process.argv[2] && resolve(process.argv[2]);
if (!bin) throw new Error("usage: smoke.mjs <path-to-dingo-server>");
const token = randomBytes(32).toString("hex");
// Deployment settings (DINGO_*) must never leak into the throwaway server or browser.
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("DINGO_")));
const redact = (v) => String(v?.message ?? v).split(token).join("[redacted]");
const until = async (what, ok, ms = 8000) => {
  const end = Date.now() + ms;
  while (!ok()) {
    if (Date.now() > end) throw new Error("Timed out waiting for " + what);
    await delay(20);
  }
};

let dir, server, browser;
async function cleanup() {
  await browser?.close().catch(() => {});
  if (server?.pid && server.exitCode === null && !server.signalCode) {
    const force = setTimeout(() => server.kill("SIGKILL"), 5000);
    server.kill("SIGTERM");
    await once(server, "exit");
    clearTimeout(force);
  }
  if (dir) await rm(dir, { recursive: true, force: true });
}
for (const sig of ["SIGINT", "SIGTERM"]) process.once(sig, () => cleanup().finally(() => process.exit(1)));

async function run() {
  dir = await mkdtemp(join(tmpdir(), "dingo-smoke-"));
  server = spawn(bin, ["--data-dir", dir, "serve", "--bind", "127.0.0.1:0"], {
    env: { ...env, DINGO_ADMIN_TOKEN: token },
    stdio: ["ignore", "pipe", "ignore"],
  });
  await once(server, "spawn");
  // The banner also prints secrets (config key), so it is parsed for the port and never echoed.
  let banner = "";
  server.stdout.on("data", (chunk) => (banner = (banner + chunk).slice(-4096)));
  await until("server banner on loopback", () => /http:\/\/127\.0\.0\.1:\d+/.test(banner) || server.exitCode !== null, 15000);
  const port = banner.match(/http:\/\/127\.0\.0\.1:(\d+)/)?.[1];
  assert.ok(port, "dingo-server exited before it announced a listener");
  const base = `http://127.0.0.1:${port}`;

  browser = await chromium.launch({
    env,
    executablePath: process.env.DINGO_SMOKE_CHROMIUM || undefined,
    args: process.getuid?.() === 0 ? ["--no-sandbox"] : [],
  });
  const page = await (await browser.newContext({ locale: "en-US", viewport: { width: 1280, height: 900 } })).newPage();
  page.setDefaultTimeout(10000);
  const problems = [];
  let started = 0;
  let finished = 0;
  const watches = (request) => {
    const url = new URL(request.url());
    return url.pathname === "/admin/api/live" && url.searchParams.get("watch") === "1";
  };
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  page.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
  page.on("response", (r) => r.status() >= 400 && problems.push(`HTTP ${r.status()} ${new URL(r.url()).pathname}`));
  page.on("requestfailed", (r) => !/ABORTED/.test(r.failure()?.errorText ?? "") && problems.push(`failed ${new URL(r.url()).pathname}`));
  // Connections also watches /live for its active rows; the cadence checked here is the Live page's.
  const counted = new WeakSet();
  page.on("request", (request) => {
    if (watches(request) && page.url().endsWith("#/live")) {
      counted.add(request);
      started++;
    }
  });
  page.on("requestfinished", (request) => { if (counted.has(request)) finished++; });
  await page.clock.install({ time: new Date("2026-01-01T00:00:00Z") });
  await page.clock.pauseAt(new Date("2026-01-01T01:00:00Z"));

  // Real sign-in through the real API.
  await page.goto(`${base}/admin/`);
  await page.fill("input[name=token]", token);
  await page.click("button[type=submit]");
  await page.locator("nav.side").waitFor();

  // Every route must mount real page content: the shell container, a spinner or an error boundary is not enough.
  for (const route of ROUTES) {
    await page.locator('nav a[href="#/' + route + '"]').click();
    const view = page.locator(`[data-page=${route}]:not([hidden])`);
    await view.locator("section.page, .error-state").first().waitFor();
    assert.equal(await view.locator(".error-state").count(), 0, `${route}: error boundary shown`);
    assert.ok(await view.locator("section.page").isVisible(), `${route}: page content missing`);
    if (route === "config") {
      // Back must close the portal, cancel the pending discard and keep the unsaved node.
      await view.getByRole("button", { name: "AnyTLS", exact: true }).click();
      const discard = view.getByRole("button", { name: "Discard changes" });
      await discard.click();
      await page.getByRole("dialog").waitFor();
      await page.goBack();
      await page.locator("[data-page=users]").waitFor();
      assert.equal(await page.getByRole("dialog").count(), 0, "config dialog leaked across routes");
      await page.goForward();
      await discard.waitFor();
      assert.ok(await discard.isEnabled(), "draft lost on history navigation");
    }
  }

  // Timers use virtual time. HTTP and response rendering still run in real time.
  async function expectRequests(expected, advance = 0) {
    if (advance) await page.clock.runFor(advance);
    await until("live response", () => finished >= expected);
    await delay(100);
    assert.equal(started, expected, "unexpected live polling cadence");
  }
  await expectRequests(1);
  await expectRequests(1, 2499);
  await expectRequests(2, 1);
  const live = page.locator("[data-page=live]");
  await live.getByRole("button", { name: "Pause" }).click();
  await expectRequests(2, 10000);
  await live.getByRole("button", { name: "Resume" }).click();
  await expectRequests(3);
  await expectRequests(4, 2500);
  await page.locator('nav a[href="#/overview"]').click();
  await live.waitFor({ state: "hidden" });
  await expectRequests(4, 10000);

  // Sign-out clears the session and the token never lingers in storage.
  await page.click("[data-logout]");
  await page.locator("input[name=token]").waitFor();
  assert.ok(await page.evaluate((t) => sessionStorage.length === 0 && !JSON.stringify(localStorage).includes(t) && !location.hash, token));
  assert.deepEqual(problems, [], `browser reported problems:\n${problems.join("\n")}`);
  console.log(`smoke ok: ${ROUTES.length} routes mounted, /live cadence/pause/resume/leave verified (${started} requests)`);
}

try {
  await run();
} catch (error) {
  console.error(`smoke failed: ${redact(error)}`);
  process.exitCode = 1;
} finally {
  await cleanup().catch((e) => console.error(`cleanup failed: ${redact(e)}`));
}
