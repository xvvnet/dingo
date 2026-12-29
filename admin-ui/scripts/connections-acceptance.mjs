// Real-browser acceptance for Connections: pnpm --dir admin-ui build, rebuild dingo-server, then
// pnpm --dir admin-ui exec node scripts/connections-acceptance.mjs <path-to-dingo-server>
// Starts its own server on loopback with a temporary database. All samples are synthetic: they are
// sent over the real login, /v1/diagnostics and /v1/events interfaces, not produced by a device.
import { execFileSync, spawn } from "node:child_process";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";

const bin = process.argv[2] && resolve(process.argv[2]);
if (!bin) throw new Error("usage: connections-acceptance.mjs <path-to-dingo-server>");
const token = randomBytes(32).toString("hex");
const password = randomBytes(16).toString("hex");
// Deployment settings (DINGO_*) must never leak into the throwaway server or browser.
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("DINGO_")));
const ALICE = "alice@example.test";
const BOB = "bob@example.test";
const CAROL = "carol@example.test"; // Routing scenarios only.
const DAVE = "dave@example.test"; // Overview route rows only.
const ERIN = "erin@example.test"; // Paging only.

let dir, server, browser, pump;
const sockets = [];
async function cleanup() {
  clearInterval(pump);
  for (const ws of sockets) ws.close();
  await browser?.close().catch(() => {});
  if (server?.pid && server.exitCode === null && !server.signalCode) {
    const force = setTimeout(() => server.kill("SIGKILL"), 5000);
    server.kill("SIGTERM");
    await once(server, "exit");
    clearTimeout(force);
  }
  if (dir) await rm(dir, { recursive: true, force: true });
}

const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const LONG_HOP = "长".repeat(128);
const CHAIN = ["HK-01", "HK-Auto", "Proxy"]; // Leaf first, as clients report it.
const now = Date.now();

/** A completed sample. `route: []` and no `detail` is what older clients send. */
function sample(n, domain, extra = {}) {
  return {
    id: uuid(n),
    startedAt: now - 60_000 + n,
    endedAt: now - 30_000 + n,
    domain,
    uploaded: 100 + n,
    downloaded: 200 + n,
    route: CHAIN,
    network: "tcp",
    ...extra,
  };
}

const tlsFailed = { stage: "handshake", reason: "tlsFailed", appProtocol: "tls", port: 443, proxyProtocol: "trojan", routeState: "confirmed", group: "Proxy", node: "HK-01" };
const HISTORY = [
  sample(1, "success.example.com", {
    status: "closed",
    latencyMs: 42,
    detail: { success: true, appProtocol: "https", port: 443, proxyProtocol: "ss", routeState: "confirmed", group: "Proxy", node: "HK-01" },
  }),
  sample(2, "legacy.example.com", { route: [], status: "closed", network: undefined }),
  sample(3, "failed.example.com", { status: "failed", latencyMs: 0, detail: tlsFailed }),
  sample(4, "failed-again.example.com", { status: "failed", detail: tlsFailed }),
  sample(5, "timeout.example.com", { status: "timeout", network: "udp", detail: { stage: "relay", reason: "noResponse", appProtocol: "quic", port: 443 } }),
  sample(6, "blocked.example.com", { status: "blocked", route: ["拦截"] }),
  sample(7, "nonode.example.com", { status: "failed", route: [], detail: { stage: "routing", reason: "noAvailableNodes", routeState: "unresolved", group: "Proxy" } }),
  sample(8, "dns.example.com", { status: "closed", network: "udp", route: ["直连"], detail: { appProtocol: "dns", port: 53 } }),
  sample(9, "longhop.example.com", { status: "closed", route: [LONG_HOP, "Proxy"] }),
];

// Load balancing: the client reports the preselected chain, `detail` what the dial did.
const PICKED = ["香港-02", "香港自动", "负载均衡"];
const balanced = (n, domain, detail, extra = {}) =>
  sample(n, domain, {
    status: "closed",
    route: PICKED,
    policy: "负载均衡",
    outbound: "香港-02",
    detail: detail && { group: "负载均衡", ...detail },
    ...extra,
  });
const ROUTING = [
  balanced(301, "moved.example.com", { routeState: "confirmed", node: "HK 01" }),
  balanced(302, "same.example.com", { routeState: "confirmed", node: "香港-02" }),
  balanced(303, "planned.example.com", { routeState: "planned" }),
  balanced(304, "empty.example.com", { routeState: "unresolved" }, { route: ["负载均衡"], outbound: "负载均衡" }),
  // A dropped chain: `policy` and `outbound` must not be turned into one.
  balanced(305, "dropped.example.com", { routeState: "planned", group: undefined }, { route: [], outbound: "未知出口" }),
  balanced(306, "older.example.com", undefined, { route: [], outbound: "JP-02" }),
];
const LIVE_ROUTING = balanced(307, "moving.example.com", { routeState: "confirmed", node: "HK 01" }, { endedAt: 0, status: "active" });

// Route rows whose names contain one another. `route` is leaf first; heavier rows rank higher.
const HK = "Hong Kong";
const planned = { routeState: "planned", group: HK };
const drill = (n, domain, route, detail, extra = {}) => sample(n, domain, { status: "closed", route, detail, ...extra });
const DRILL = [
  drill(401, "group-a.example.com", ["HK 01", HK], planned),
  drill(402, "group-b.example.com", ["HK 02", HK], planned),
  drill(403, "alone.example.com", [HK]),
  drill(404, "node.example.com", ["HK 01", HK]),
  drill(405, "outer.example.com", [HK, "Proxy"]),
  drill(406, "similar.example.com", [`${HK} 2`]),
  drill(407, "nested.example.com", ["HK 01", HK, "Proxy"]),
  drill(408, "nopath.example.com", []),
  drill(409, "nopath-unresolved.example.com", [], { routeState: "unresolved" }),
  // Outside the default 24 hours, inside 7 days.
  drill(410, "earlier.example.com", ["HK 03", HK], planned, { startedAt: now - 3 * 86_400_000, endedAt: now - 3 * 86_400_000 + 1000 }),
];

/** Active flows of the current client, and of one that predates `status`, `route` and `detail`. */
const LIVE = [
  { id: uuid(101), startedAt: now - 5000, domain: "live.example.com", uploaded: 1, downloaded: 2, rule: "MATCH", policy: "Proxy", outbound: "HK-01", route: CHAIN, network: "tcp", status: "active", latencyMs: 0, detail: { appProtocol: "tls", port: 443, proxyProtocol: "ss", routeState: "confirmed", group: "Proxy", node: "HK-01" } },
  { id: uuid(102), startedAt: now - 6000, domain: "live-legacy.example.com", uploaded: 3, downloaded: 4, rule: "MATCH", policy: "Proxy", outbound: "JP-02" },
  // Already in history: the stale live entry must not be listed twice.
  { id: uuid(1), startedAt: now - 60_000, domain: "success.example.com", uploaded: 1, downloaded: 1, rule: "MATCH", policy: "Proxy", outbound: "HK-01", route: CHAIN, network: "tcp", status: "active" },
  { id: uuid(103), startedAt: now - 7000, domain: "live-udp.example.com", uploaded: 5, downloaded: 6, rule: "MATCH", policy: "Proxy", outbound: "HK-01", route: ["HK-01", "Proxy"], network: "udp", status: "active", detail: { appProtocol: "quic", port: 443 } },
];

async function run() {
  dir = await mkdtemp(join(tmpdir(), "dingo-connections-"));
  for (const email of [ALICE, BOB, CAROL, DAVE, ERIN]) {
    execFileSync(bin, ["--data-dir", dir, "user", "create", "--email", email, "--password-stdin"], {
      env,
      input: password + "\n",
      stdio: ["pipe", "ignore", "pipe"],
    });
  }
  server = spawn(bin, ["--data-dir", dir, "serve", "--bind", "127.0.0.1:0"], {
    env: { ...env, DINGO_ADMIN_TOKEN: token },
    stdio: ["ignore", "pipe", "ignore"],
  });
  await once(server, "spawn");
  // The banner also prints secrets (config key), so it is parsed for the port and never echoed.
  let banner = "";
  server.stdout.on("data", (chunk) => (banner = (banner + chunk).slice(-4096)));
  for (let i = 0; i < 500 && !/http:\/\/127\.0\.0\.1:\d+/.test(banner); i++) await delay(20);
  const port = banner.match(/http:\/\/127\.0\.0\.1:(\d+)/)?.[1];
  assert.ok(port, "dingo-server did not announce a listener");
  const base = `http://127.0.0.1:${port}`;

  const call = async (path, bearer, body) => {
    const res = await fetch(base + path, {
      method: body ? "POST" : "GET",
      headers: { Authorization: `Bearer ${bearer}`, "Content-Type": "application/json" },
      body: body && JSON.stringify(body),
    });
    assert.equal(res.status, 200, `${path}: HTTP ${res.status}`);
    return res.json();
  };
  const login = async (email, deviceId) => {
    const res = await fetch(`${base}/v1/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password, deviceId }),
    });
    assert.equal(res.status, 200, "login");
    return (await res.json()).token;
  };

  // One account with two devices, and a second account that reuses a device id and connection id.
  const alice = await login(ALICE, "dev-1");
  const aliceTwo = await login(ALICE, "dev-2");
  const bob = await login(BOB, "dev-1");
  await call("/v1/diagnostics", alice, { connections: HISTORY });
  await call("/v1/diagnostics", aliceTwo, { connections: [sample(20, "second-device.example.com", { status: "closed" })] });
  await call("/v1/diagnostics", bob, { connections: [sample(3, "bob.example.com", { status: "failed", detail: tlsFailed })] });

  const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/events`, { headers: { Authorization: `Bearer ${alice}` } });
  sockets.push(ws);
  await once(ws, "open");
  const send = () => {
    ws.send(JSON.stringify({ type: "heartbeat", revision: 0, state: "connected", uploaded: 0, downloaded: 0, activeTcp: 2 }));
    ws.send(JSON.stringify({ type: "connections", flows: LIVE, partial: false }));
  };
  send();
  pump = setInterval(send, 1000);

  // Server contract first, so a UI failure below cannot be mistaken for an API one.
  const api = async (query) => (await call(`/admin/api/connections?${query}`, token)).connections;
  const names = async (query) => (await api(query)).map((c) => c.domain.split(".")[0]).sort();
  const mine = `email=${ALICE}&deviceId=dev-1`;
  assert.deepEqual(await names(`${mine}&status=success`), ["success"]);
  assert.deepEqual(await names(`${mine}&status=closed`), ["dns", "legacy", "longhop"]);
  assert.deepEqual(await names(`${mine}&status=failed`), ["failed", "failed-again", "nonode"]);
  assert.deepEqual(await names(`${mine}&status=timeout`), ["timeout"]);
  assert.deepEqual(await names(`${mine}&status=blocked`), ["blocked"]);
  assert.deepEqual(await names(`${mine}&status=active`), []);
  assert.deepEqual(await names(`${mine}&network=udp`), ["dns", "timeout"]);
  assert.deepEqual(await names(`${mine}&appProtocol=quic`), ["timeout"]);
  assert.deepEqual(await names(`${mine}&reason=noAvailableNodes&stage=routing`), ["nonode"]);
  assert.deepEqual(await names(`${mine}&route=HK-Auto%20%E2%86%92%20Proxy`), ["failed", "failed-again", "success", "timeout"]);
  assert.deepEqual((await api(`${mine}&domain=longhop`))[0].route, [LONG_HOP, "Proxy"]);
  assert.equal((await api(`${mine}&domain=failed.example`))[0].latencyMs, 0);
  const logs = (await call(`/admin/api/logs?email=${ALICE}&deviceId=dev-1&module=connection`, token)).logs;
  const merged = logs.find((l) => l.reason === "tlsFailed");
  assert.equal(merged.count, 2, "two equal failures merge");
  assert.equal(merged.connectionId, uuid(3), "the merged log keeps its first connection");

  browser = await chromium.launch({
    env,
    executablePath: process.env.DINGO_SMOKE_CHROMIUM || undefined,
    args: process.getuid?.() === 0 ? ["--no-sandbox"] : [],
  });
  const page = await (await browser.newContext({ locale: "en-US", viewport: { width: 1400, height: 1000 } })).newPage();
  page.setDefaultTimeout(10000);
  const problems = [];
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  page.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
  page.on("response", (r) => r.status() >= 400 && problems.push(`HTTP ${r.status()} ${new URL(r.url()).pathname}`));

  await page.goto(`${base}/admin/`);
  await page.fill("input[name=token]", token);
  await page.click("button[type=submit]");
  await page.locator("nav.side").waitFor();
  await page.locator('nav a[href="#/connections"]').click();

  const view = page.locator("[data-page=connections]:not([hidden])");
  const rows = view.locator("tbody tr.tr-row");
  const shown = async () =>
    (await rows.locator("td .tr-domain").allTextContents()).map((d) => d.split(".")[0]).sort();
  const expectRows = async (want, what) => {
    const sorted = [...want].sort();
    let got;
    for (let i = 0; i < 300; i++) {
      got = await shown();
      if (JSON.stringify(got) === JSON.stringify(sorted)) break;
      await delay(20);
    }
    assert.deepEqual(got, sorted, what);
  };
  const rowOf = (name) => rows.filter({ has: page.locator(".tr-domain", { hasText: new RegExp(`^${name}\\.example`) }) });
  const userSelect = view.locator(".tr-filters select").first();
  const deviceSelect = view.locator(".tr-filters select").nth(1);

  const ALL = ["success", "legacy", "failed", "failed-again", "timeout", "blocked", "nonode", "dns", "longhop"];
  const ACTIVE = ["live", "live-legacy", "live-udp"];

  // Account and device search never cross: same device id and connection id under another account.
  await userSelect.selectOption(ALICE);
  await expectRows([...ALL, "second-device", ...ACTIVE], "one account, every device, live and history merged once");
  await deviceSelect.selectOption("dev-2");
  await expectRows(["second-device"], "second device only");
  await userSelect.selectOption(BOB);
  await deviceSelect.selectOption("dev-1");
  await expectRows(["bob"], "same device id under another account");
  await userSelect.selectOption(ALICE);
  await deviceSelect.selectOption("dev-1");
  await expectRows([...ALL, ...ACTIVE], "first device");

  await view.getByRole("button", { name: "More filters" }).click();
  const pick = (option) => view.locator(`select:has(option[value="${option}"])`);
  const status = pick("blocked");
  for (const [value, want] of [
    ["active", ACTIVE],
    ["success", ["success"]],
    ["failed", ["failed", "failed-again", "nonode"]],
    ["timeout", ["timeout"]],
    ["blocked", ["blocked"]],
    ["closed", ["legacy", "dns", "longhop"]],
  ]) {
    await status.selectOption(value);
    await expectRows(want, `status ${value}`);
  }
  await status.selectOption("");

  await pick("udp").selectOption("udp");
  await expectRows(["timeout", "dns", "live-udp"], "UDP");
  await pick("udp").selectOption("tcp");
  await expectRows(["success", "failed", "failed-again", "blocked", "nonode", "longhop", "live"], "TCP");
  await pick("udp").selectOption("");
  await pick("quic").selectOption("quic");
  await expectRows(["timeout", "live-udp"], "application protocol");
  await pick("quic").selectOption("");
  await pick("tlsFailed").selectOption("tlsFailed");
  await expectRows(["failed", "failed-again"], "reason");
  await pick("tlsFailed").selectOption("");
  const proxy = view.getByPlaceholder(/proxy protocol/i);
  await proxy.fill("SS");
  await expectRows(["success", "live"], "proxy protocol, any case");
  await proxy.fill("");
  const route = view.getByRole("searchbox", { name: "Search by route" });
  await route.fill("HK-Auto>Proxy");
  await expectRows(["success", "failed", "failed-again", "timeout", "live"], "route joined with >");
  await route.fill("");
  await expectRows([...ALL, ...ACTIVE], "filters cleared");

  // Details: multi-level route, no available node, unmeasured latency, legacy record.
  const detailOf = async (name) => {
    await rowOf(name).locator("td").first().click();
    const text = await view.locator("tr.tr-det").innerText();
    await rowOf(name).locator("td").first().click();
    return text;
  };
  const failed = await detailOf("failed");
  for (const want of ["Proxy → HK-Auto → HK-01", "trojan", "443", "TLS"]) assert.ok(failed.includes(want), `failed detail lacks ${want}:\n${failed}`);
  assert.ok(!/\b0 ms\b/.test(failed), "0 ms must not be shown as a measurement");
  assert.match(await detailOf("success"), /42 ms/);
  const nonode = await detailOf("nonode");
  assert.match(nonode, /No available nodes/i);
  assert.match(nonode, /Unresolved/);
  assert.ok((await detailOf("legacy")).includes("Closed"));
  assert.ok((await detailOf("longhop")).includes(`Proxy → ${LONG_HOP}`));

  // Connection → logs within five minutes of it, for the same account and device.
  const logRequest = page.waitForRequest((r) => new URL(r.url()).pathname === "/admin/api/logs");
  await rowOf("failed").locator("td").first().click();
  await view.locator("[data-action=logs]").click();
  const query = new URL((await logRequest).url()).searchParams;
  assert.deepEqual(
    [query.get("email"), query.get("deviceId"), Number(query.get("from")), Number(query.get("to"))],
    [ALICE, "dev-1", HISTORY[2].endedAt - 300_000, HISTORY[2].endedAt + 300_000],
  );
  const logsView = page.locator("[data-page=logs]:not([hidden])");
  const logRow = logsView.locator("tbody tr.tr-row");
  await logRow.first().waitFor();

  // Merged log → its representative connection.
  const around = logsView.locator("[data-action=around]");
  for (let i = 0; i < (await logRow.count()); i++) {
    await logRow.nth(i).locator("td").first().click();
    if ((await logsView.locator("tr.tr-det").innerText()).includes(uuid(3))) break;
  }
  await around.click();
  await view.locator("[data-chip=connection]").waitFor();
  await delay(300);
  await expectRows(["failed"], "representative connection only");
  assert.equal(await userSelect.inputValue(), ALICE);
  assert.equal(await deviceSelect.inputValue(), "dev-1");

  // A live snapshot that lags behind history stays hidden when the ended sample is not on the page:
  // one is pushed to a later page by newer samples, one is excluded by the domain filter.
  const newer = Array.from({ length: 55 }, (_, i) => sample(200 + i, `filler${i}.example.com`, { status: "closed", endedAt: now - 1000 + i }));
  for (let i = 0; i < newer.length; i += 20) await call("/v1/diagnostics", alice, { connections: newer.slice(i, i + 20) });
  LIVE.push({ ...LIVE[0], id: uuid(3), domain: "stale-name.example.com" });
  // The same connection ids on another device and another account are different connections.
  for (const [bearer, domain] of [[aliceTwo, "other-device"], [bob, "other-account"]]) {
    const socket = new WebSocket(`ws://127.0.0.1:${port}/v1/events`, { headers: { Authorization: `Bearer ${bearer}` } });
    sockets.push(socket);
    await once(socket, "open");
    socket.send(JSON.stringify({ type: "connections", flows: [{ ...LIVE[2], domain: `${domain}.example.com` }], partial: false }));
  }
  await delay(1500);
  await view.locator("[data-chip=connection]").click();
  await userSelect.selectOption("");
  const search = view.locator(".tr-search input").first();
  await search.fill("");
  const elsewhere = [...ACTIVE, "other-device", "other-account"];
  await status.selectOption("active");
  await expectRows(elsewhere, "Active filter: ended flows outside the history page stay hidden");
  await status.selectOption("");
  await search.fill("stale-name");
  await expectRows([], "a filter that hides the ended sample does not revive its live entry");
  await search.fill("");
  const next = view.getByRole("button", { name: "Next page" });
  await rows.filter({ hasText: "filler54" }).waitFor();
  assert.ok(!(await shown()).includes("success"), "the ended sample is on a later page");
  assert.equal((await shown()).filter((d) => !d.startsWith("filler")).sort().join(), [...elsewhere].sort().join());
  await next.click();
  await rowOf("success").waitFor();
  assert.equal(await rowOf("success").count(), 1);

  // Routing truth, over the same server: history filters, stats, then both languages in the browser.
  const carol = await login(CAROL, "dev-1");
  await call("/v1/diagnostics", carol, { connections: ROUTING });
  const carolSocket = new WebSocket(`ws://127.0.0.1:${port}/v1/events`, { headers: { Authorization: `Bearer ${carol}` } });
  sockets.push(carolSocket);
  await once(carolSocket, "open");
  const sendRouting = () => carolSocket.send(JSON.stringify({ type: "connections", flows: [LIVE_ROUTING], partial: false }));
  sendRouting();
  sockets.push({ close: clearInterval.bind(null, setInterval(sendRouting, 1000)) });
  const carols = async (query) => names(`email=${CAROL}&${query}`);
  const encoded = encodeURIComponent;
  assert.deepEqual(await carols(`route=${encoded("香港-02")}`), ["same"]);
  assert.deepEqual(await carols(`route=${encoded("负载均衡 → HK 01")}`), ["moved"]);
  assert.deepEqual(await carols(`outbound=${encoded("香港-02")}`), ["same"]);
  const top = (await call(`/admin/api/stats?email=${CAROL}`, token)).topRoutes
    .map((r) => [r.route, r.count, r.unconfirmed === true])
    .sort();
  assert.deepEqual(
    top,
    [["", 1, false], ["", 1, true], ["HK 01 → 负载均衡", 1, false], ["负载均衡", 2, true], ["香港-02 → 香港自动 → 负载均衡", 1, false]].sort(),
  );

  for (const [locale, unconfirmed, planned, partial, unresolved, statsNote] of [
    ["en-US", "Unconfirmed", "Planned, unconfirmed", "Path unconfirmed", "Node unresolved", "Node unconfirmed"],
    ["zh-CN", "未确认", "预选未确认", "中间路径未确认", "节点未确定", "节点未确认"],
  ]) {
    const other = await (await browser.newContext({ locale, viewport: { width: 1400, height: 1000 } })).newPage();
    other.setDefaultTimeout(10000);
    other.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
    other.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
    await other.goto(`${base}/admin/`);
    await other.fill("input[name=token]", token);
    await other.click("button[type=submit]");
    await other.locator("nav.side").waitFor();
    await other.locator('nav a[href="#/connections"]').click();
    const table = other.locator("[data-page=connections]:not([hidden])");
    await table.locator(".tr-filters select").first().selectOption(CAROL);
    const row = (name) =>
      table.locator("tbody tr.tr-row").filter({ has: other.locator(".tr-domain", { hasText: new RegExp(`^${name}\\.example`) }) });
    await row("moving").waitFor();
    const cell = async (name) => (await row(name).locator("td").nth(2).innerText()).replace(/\s*›\s*/g, "›").replace(/\s+/g, " ").trim();
    for (const name of ["moved", "moving"]) assert.equal(await cell(name), `负载均衡›HK 01 ${partial}`, `${locale} ${name}`);
    assert.equal(await cell("same"), "负载均衡›香港自动›香港-02");
    assert.equal(await cell("planned"), `负载均衡 ${planned}`);
    assert.equal(await cell("empty"), `负载均衡 ${unresolved}`);
    assert.equal((await cell("dropped")).replace("— ", "—"), `—${planned}`);
    assert.equal(await cell("older"), "—");
    await row("planned").locator("td").first().click();
    const detail = await table.locator("tr.tr-det").innerText();
    assert.ok(detail.includes(unconfirmed) && !detail.includes("香港"), `${locale} planned detail:\n${detail}`);
    await row("planned").locator("td").first().click();
    // Search in the order the route is shown; the unused preselection finds only the row that used it.
    const box = table.locator("input[type=search]").and(table.getByRole("searchbox", { name: /route|路由/i }));
    const left = async (query, want) => {
      await box.fill(query);
      let got;
      for (let i = 0; i < 300; i++) {
        got = (await table.locator("tbody tr.tr-row td .tr-domain").allTextContents()).map((d) => d.split(".")[0]).sort();
        if (JSON.stringify(got) === JSON.stringify(want)) break;
        await delay(20);
      }
      assert.deepEqual(got, want, `${locale} search ${query}`);
    };
    await left("负载均衡 → HK 01", ["moved", "moving"]);
    await left("香港-02", ["same"]);
    await left("", ["dropped", "empty", "moved", "moving", "older", "planned", "same"]);

    await other.locator('nav a[href="#/live"]').click();
    const live = other.locator("[data-page=live]:not([hidden])");
    const flowRow = live.locator("tbody tr.tr-row").filter({ hasText: "moving.example.com" });
    const liveCell = await flowRow.innerText();
    assert.ok(liveCell.includes("HK 01") && liveCell.includes(partial) && !liveCell.includes("香港-02"), `${locale} live:\n${liveCell}`);

    await other.locator('nav a[href="#/overview"]').click();
    const overview = other.locator("[data-page=overview]:not([hidden])");
    await overview.getByText(`负载均衡 · ${statsNote}`).waitFor();
    await other.context().close();
  }

  // Overview route row → exactly the stored connections it counted, in the same account, device and range.
  const dave = await login(DAVE, "dev-1");
  await call("/v1/diagnostics", dave, { connections: DRILL });
  await call("/v1/diagnostics", await login(DAVE, "dev-2"), { connections: [drill(420, "other-device.example.com", ["HK 01", HK], planned)] });
  const daveSocket = new WebSocket(`ws://127.0.0.1:${port}/v1/events`, { headers: { Authorization: `Bearer ${dave}` } });
  sockets.push(daveSocket);
  await once(daveSocket, "open");
  // A live flow on the very same route: an opened row is history and must not list it.
  const moving = drill(430, "running.example.com", ["HK 01", HK], planned, { endedAt: 0, status: "active" });
  const sendDrill = () => daveSocket.send(JSON.stringify({ type: "connections", flows: [moving], partial: false }));
  sendDrill();
  sockets.push({ close: clearInterval.bind(null, setInterval(sendDrill, 1000)) });

  await page.locator('nav a[href="#/overview"]').click();
  const summary = page.locator("[data-page=overview]:not([hidden])");
  await summary.locator("select").first().selectOption(DAVE);
  await summary.locator("select").nth(1).selectOption("dev-1");
  const routeRow = (label) => summary.locator(`button.tr-trow[title="${label}"]`);
  const chip = view.locator("[data-chip=route]");
  const pending = `${HK} · Node unconfirmed`;
  const open = async (label, want) => {
    await page.locator('nav a[href="#/overview"]').click();
    await routeRow(label).click();
    await chip.waitFor();
    await expectRows(want, `route row ${label}`);
    assert.equal(await userSelect.inputValue(), DAVE);
    assert.equal(await deviceSelect.inputValue(), "dev-1");
    assert.equal(await route.inputValue(), "", "an exact row is not a text search");
  };
  await open(pending, ["group-a", "group-b"]);
  await delay(2500);
  await expectRows(["group-a", "group-b"], "no live row joins an opened route");
  await open(HK, ["alone"]);
  await open(`${HK} → HK 01`, ["node"]);
  await open(`Proxy → ${HK}`, ["outer"]);
  await open(`${HK} 2`, ["similar"]);
  await open("—", ["nopath"]);
  await open("— · Node unconfirmed", ["nopath-unresolved"]);

  // The picked range travels with the row.
  await page.locator('nav a[href="#/overview"]').click();
  await summary.getByRole("radio", { name: "7d" }).click();
  await open(pending, ["group-a", "group-b", "earlier"]);
  assert.equal(await view.getByRole("radio", { name: "7d" }).getAttribute("aria-checked"), "true");
  await view.getByRole("radio", { name: "24h" }).click();
  await expectRows(["group-a", "group-b"], "the exact route stays while the range changes");
  await page.locator('nav a[href="#/overview"]').click();
  await summary.getByRole("radio", { name: "24h" }).click();
  await open(pending, ["group-a", "group-b"]);

  // Clearing it brings back live rows and everything else; typing searches substrings as before.
  const everything = ["group-a", "group-b", "alone", "node", "outer", "similar", "nested", "nopath", "nopath-unresolved", "running"];
  await chip.click();
  await chip.waitFor({ state: "detached" });
  await expectRows(everything, "exact route cleared");
  await open(pending, ["group-a", "group-b"]);
  await route.fill(HK);
  await chip.waitFor({ state: "detached" });
  await expectRows(everything.filter((d) => !d.startsWith("nopath")), "manual search is a substring search");
  await route.fill(`HK 01 → ${HK}`);
  // The live flow is only planned, so it claims its group and no node.
  await expectRows(["node", "nested"], "manual search matches either direction");

  // Another page's link into Connections drops the exact route.
  await open(pending, ["group-a", "group-b"]);
  await page.locator('nav a[href="#/users"]').click();
  const users = page.locator("[data-page=users]:not([hidden])");
  await users.getByRole("button", { name: new RegExp(DAVE) }).first().click();
  await users.locator("button[aria-controls][aria-expanded=false]").first().click();
  await users.getByRole("button", { name: "Connection history" }).click();
  await chip.waitFor({ state: "detached" });

  // Paging while uploads continue: 120 rows ending in the same millisecond, and new ones between pages.
  const erin = await login(ERIN, "dev-1");
  const paged = (from, count, name, endedAt) =>
    Array.from({ length: count }, (_, i) => sample(from + i, `${name}-${from + i}.example.com`, { status: "closed", endedAt }));
  for (let from = 1000; from < 1120; from += 30) await call("/v1/diagnostics", erin, { connections: paged(from, 30, "old", now - 20_000) });
  await page.locator('nav a[href="#/connections"]').click();
  await route.fill("");
  await userSelect.selectOption(ERIN);
  const names50 = async (first) => {
    await view.locator("tbody tr.tr-row .tr-domain", { hasText: first }).first().waitFor();
    return rows.locator("td .tr-domain").allTextContents();
  };
  const older = view.getByRole("button", { name: "Next page" });
  const prev = view.getByRole("button", { name: "Previous page" });
  const turn = async (button, first) => {
    await button.click();
    return names50(first);
  };
  const first = await names50("old-1119.");
  await call("/v1/diagnostics", erin, { connections: paged(2000, 20, "new", now - 1000) });
  const second = await turn(older, "old-1069.");
  await call("/v1/diagnostics", erin, { connections: paged(3000, 20, "newer", now - 500) });
  const third = await turn(older, "old-1019.");
  assert.deepEqual([first.length, second.length, third.length], [50, 50, 20]);
  assert.equal(new Set([...first, ...second, ...third]).size, 120, "no row repeated or skipped");
  assert.ok(await older.isDisabled(), "last page");
  assert.match(await view.locator(".tr-pager span").first().innerText(), /101.+120.+160/);
  assert.deepEqual(await turn(prev, "old-1069."), second, "the previous page is unchanged");
  // Back on the first page, everything that arrived is at the top.
  assert.ok((await turn(prev, "newer-3019."))[20].startsWith("new-2019."));
  assert.ok(await prev.isDisabled());
  // A changed filter starts again at its first page.
  await turn(older, "old-1109.");
  const domain = view.getByRole("searchbox", { name: /domain/i });
  await domain.fill("old-10");
  await view.locator(".tr-pager span", { hasText: /^1\D+50\D+100\b/ }).waitFor();
  assert.equal((await names50("old-1099."))[0], "old-1099.example.com");
  assert.ok(await prev.isDisabled(), "filtering returns to the first page");

  assert.deepEqual(problems, [], `browser reported problems:\n${problems.join("\n")}`);
  console.log("connections acceptance ok (synthetic data, real server and browser)");
}

try {
  await run();
} catch (error) {
  console.error(`acceptance failed: ${String(error?.stack ?? error).split(token).join("[redacted]")}`);
  process.exitCode = 1;
} finally {
  await cleanup().catch((e) => console.error(`cleanup failed: ${e.message}`));
}
