// Real-browser acceptance for device diagnostics: pnpm --dir admin-ui build, rebuild dingo-server,
// then pnpm --dir admin-ui exec node scripts/diagnostics-acceptance.mjs <dingo-server> [screenshot-dir]
// Starts its own server on loopback with a temporary database. Devices are synthetic: they speak the
// real login and /v1/events protocol and answer probes with rows shaped like engine/probe.rs's.
// Nothing is measured and nothing leaves the machine. Takes about two minutes (one real timeout).
import { execFileSync, spawn } from "node:child_process";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";

const bin = process.argv[2] && resolve(process.argv[2]);
if (!bin) throw new Error("usage: diagnostics-acceptance.mjs <path-to-dingo-server> [screenshot-dir]");
const shots = process.argv[3] && resolve(process.argv[3]);
const token = randomBytes(32).toString("hex");
const password = randomBytes(16).toString("hex");
// Deployment settings (DINGO_*) must never leak into the throwaway server or browser.
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("DINGO_")));
const ALICE = "alice@example.test";
const BOB = "bob@example.test"; // No published configuration.
const LONG = "香港-超长节点名称-用于窄屏换行检查-01";
const PROFILE = `proxies:
  - { name: HK-01, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: synthetic }
  - { name: JP-02, type: ss, server: 127.0.0.1, port: 2, cipher: aes-128-gcm, password: synthetic }
  - { name: "${LONG}", type: ss, server: 127.0.0.1, port: 3, cipher: aes-128-gcm, password: synthetic }
rules:
  - MATCH,DIRECT
`;

let dir, server, browser;
const devices = [];
async function cleanup() {
  for (const d of devices) d.close();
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

const cli = (args, input) => execFileSync(bin, ["--data-dir", dir, ...args], { env, input, stdio: ["pipe", "ignore", "pipe"] });

/** Rows as engine/probe.rs writes them: unmeasured values are absent and `reason` says why. */
function rowsFor(command, now = Date.now()) {
  const row = (node, extra) => ({ node, protocol: "shadowsocks", ok: true, checkedAt: now, ...extra });
  switch (command.kind) {
    case "health":
      return [
        row("HK-01", { latencyMs: 87, checkedAt: now - 60_000 }),
        row("JP-02", { ok: false, reason: "not_measured" }),
        row(LONG, { ok: false, reason: "check_failed", checkedAt: now - 30_000 }),
        row("US-03", { ok: false, reason: "marked_down" }),
        { node: "HK-01", group: "Auto", protocol: "urltest", ok: true, latencyMs: 87, checkedAt: now - 60_000 },
        { ok: false, checkedAt: now, reason: "truncated" },
      ];
    case "node":
      return [row(command.node, { latencyMs: 142 })];
    case "all":
      return [row("HK-01", { latencyMs: 91 }), row("JP-02", { ok: false, reason: "connection_refused" }), row(LONG, { ok: false, reason: "not_run" })];
    case "dns":
      return [{ ok: true, latencyMs: 12, checkedAt: now }];
    case "current":
      return [{ ...row("HK-01", { latencyMs: 1 }), group: "Proxy" }];
    case "download":
      return [{ ...row("HK-01", { latencyMs: 210 }), group: "Proxy", bytes: 3_145_728, durationMs: 10_000, reason: "time_limit" }];
  }
}

async function run() {
  if (shots) await mkdir(shots, { recursive: true });
  dir = await mkdtemp(join(tmpdir(), "dingo-diagnostics-"));
  for (const email of [ALICE, BOB]) cli(["user", "create", "--email", email, "--password-stdin"], password + "\n");
  cli(["profile", "set", "--email", ALICE, "--stdin"], PROFILE);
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

  const admin = async (path, body) => {
    const res = await fetch(`${base}/admin/api${path}`, {
      method: body ? "POST" : "GET",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: body && JSON.stringify(body),
    });
    return { status: res.status, body: await res.json() };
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

  /** A synthetic device. `answer(command)` overrides the reply; returning null stays silent. */
  async function device(email, deviceId, name, options = {}) {
    const d = { email, deviceId, commands: [], debug: [], revision: 1, state: "connected", capable: true, answer: undefined, ...options };
    d.token = await login(email, deviceId);
    let timer;
    d.close = () => { clearInterval(timer); d.ws?.close(); };
    d.send = (message) => d.ws.send(JSON.stringify(message));
    d.connect = async () => {
      clearInterval(timer);
      const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/events`, { headers: { Authorization: `Bearer ${d.token}` } });
      ws.addEventListener("message", async ({ data }) => {
        if (typeof data !== "string" || !data.startsWith("{")) return;
        const event = JSON.parse(data);
        if (event.type === "logs.config") d.debug.push(event.debugMs);
        if (event.type !== "probe") return;
        d.commands.push(event);
        const reply = d.answer ? await d.answer(event) : { results: rowsFor(event) };
        if (reply && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "probe.result", id: event.id, ...reply }));
      });
      await once(ws, "open");
      d.ws = ws;
      const beat = () => ws.readyState === WebSocket.OPEN && ws.send(JSON.stringify({
        type: "heartbeat", revision: d.revision, state: d.state, uploaded: 0, downloaded: 0, activeTcp: 0,
        deviceInfo: { name, model: name, os: "android", osVersion: "16", appVersion: "1.8.0" },
        ...(d.capable ? { logs: true, capabilities: ["probe"] } : {}),
      }));
      beat();
      timer = setInterval(beat, 1000);
      await delay(250);
    };
    devices.push(d);
    return d;
  }

  const main = await device(ALICE, "dev-main-0001", "Pixel 测试机");
  const second = await device(ALICE, "dev-second-02", "第二台平板-名称特别长用于换行检查");
  const legacy = await device(ALICE, "dev-legacy-03", "旧版手机", { capable: false });
  const offline = await device(ALICE, "dev-offline-4", "离线手机");
  const stale = await device(ALICE, "dev-stale-005", "旧配置手机", { revision: 99 });
  const idle = await device(ALICE, "dev-idle-0006", "未连接手机", { state: "disconnected" });
  const bob = await device(BOB, "dev-bob-00007", "无配置手机");
  for (const d of [main, second, legacy, stale, idle, bob, offline]) await d.connect();
  offline.close();

  const now = Date.now();
  for (const d of [main, second]) {
    d.send({ type: "logs", entries: [
      { at: now - 4000, level: "error", module: "connection", code: "control_connect_failed", reason: "timeout" },
      { at: now - 3000, level: "warn", module: "config", code: "apply_failed", reason: "unsupported", resource: "ruleProvider", stage: "apply" },
    ] });
  }

  browser = await chromium.launch({
    env,
    executablePath: process.env.DINGO_SMOKE_CHROMIUM || undefined,
    args: process.getuid?.() === 0 ? ["--no-sandbox"] : [],
  });
  const context = await browser.newContext({ locale: "zh-CN", viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const problems = [];
  page.on("pageerror", (e) => problems.push(e.message));

  await page.goto(`${base}/admin/`);
  await page.fill("input[name=token]", token);
  await page.click("button[type=submit]");
  await page.locator("nav.side").waitFor();
  await page.locator('nav a[href="#/logs"]').click();
  const logs = page.locator("[data-page=logs]");
  const panel = logs.locator(".dg");
  const choose = async (email, d) => {
    await logs.locator("select[data-filter=user]").selectOption(email);
    await logs.locator("select.tr-sel").nth(1).selectOption(d.deviceId);
    await panel.waitFor();
  };
  const shot = (name, target = page) => (shots ? target.screenshot({ path: join(shots, `${name}.png`) }) : undefined);
  // The server allows one probe per device every three seconds, counted from when it accepts one. Under
  // load that can be long after the click, so wait from the answer, which never precedes acceptance.
  const answered = new Map(); // Device ID -> when the server answered its latest probe.
  let current;
  const paced = async (button) => {
    const deviceId = current;
    const previous = answered.get(deviceId);
    if (previous) await delay(Math.max(0, 3100 - (Date.now() - (await previous))));
    const answer = page
      .waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/admin/api/diagnostics")
        && r.request().postDataJSON().deviceId === deviceId, { timeout: 150_000 })
      .then(() => Date.now());
    answer.catch(() => {}); // Reported by whoever awaits it; a run may end before the answer.
    answered.set(deviceId, answer);
    await button.click();
  };
  const click = (kind) => paced(panel.locator(`button[data-kind=${kind}]`));
  const settled = async (timeout = 10_000) => {
    await panel.locator(".dg-running").waitFor({ state: "detached", timeout });
    const text = (await panel.locator("[aria-live]").innerText()).replace(/\s+/g, " ").trim();
    console.log(`    ${text}`);
    return text;
  };
  const use = async (d, email = d.email) => { current = d.deviceId; await choose(email, d); };
  const check = (name) => console.log(`✓ ${name}`);
  const has = (text, ...parts) => { for (const p of parts) assert.ok(text.includes(p), `missing "${p}" in: ${text}`); };
  const lacks = (text, ...parts) => { for (const p of parts) assert.ok(!text.includes(p), `unexpected "${p}" in: ${text}`); };

  /* Six manual diagnostics, and nothing before a click. */
  await use(main);
  await delay(500);
  assert.equal(main.commands.length, 0, "a probe ran without a click");
  await click("health");
  let text = await settled();
  has(text, "未测", "尚无健康检查记录", "最近一次健康检查失败", "连接失败后已标记为不可用", "87 毫秒", "结果过多");
  lacks(text, "not_measured", "check_failed", "marked_down", "truncated", " 0 毫秒");
  const cells = await panel.locator("tbody tr").nth(1).locator("td").allInnerTexts();
  assert.equal(cells.at(-2), "—", "an unmeasured row shows no check time");
  await shot("zh-health", panel);
  check("健康表：未测、失败原因、截断提示");

  const options = await panel.locator("datalist option").evaluateAll((list) => list.map((o) => o.value));
  assert.deepEqual(options.sort(), ["HK-01", "JP-02", "US-03", LONG].sort());
  await panel.locator(".dg-node input").fill("JP-02");
  await click("node");
  has(await settled(), "单节点 JP-02", "142 毫秒");
  assert.equal(main.commands.at(-1).node, "JP-02");
  await panel.locator(".dg-node input").fill("US-03");
  await click("node");
  has(await settled(), "已发布的配置中没有该节点");
  check("节点选择与单节点结果，未发布节点提示");

  await click("all");
  has(await settled(), "连接被拒绝", "时间用尽，未测试", "未测");
  await click("dns");
  has(await settled(), "固定 DNS", "12 毫秒");
  await click("current");
  has(await settled(), "Proxy", "1 毫秒");
  await click("download");
  has(await settled(), "3.00 MB", "到达下载时限");
  await shot("zh-download", panel);
  assert.deepEqual([...new Set(main.commands.map((c) => c.kind))].sort(), ["all", "current", "dns", "download", "health", "node"]);
  check("六类手动诊断");

  await click("download");
  text = await settled();
  assert.match(text, /请 \d+ 秒后再试/);
  check("限流显示剩余秒数");

  /* DEBUG while a probe is pending. */
  let release;
  main.answer = (command) => new Promise((done) => (release = () => done({ results: rowsFor(command) })));
  await click("dns");
  await panel.locator(".dg-running").waitFor();
  // The panel shows the run before the device has necessarily been asked.
  for (let i = 0; i < 500 && !release; i++) await delay(20);
  assert.ok(release, "the device was not asked to run the probe");
  await panel.locator("[data-debug=on]").click();
  await panel.locator("[data-debug-state]", { hasText: "已下发" }).waitFor();
  assert.ok(main.debug.at(-1) > 0, "the device was not told to debug");
  assert.equal(await panel.locator(".dg-running").count(), 1);
  release();
  has(await settled(), "12 毫秒");
  main.answer = undefined;
  main.send({ type: "logs", entries: [{ at: Date.now(), level: "debug", module: "connection", code: "control_connected" }] });
  await delay(300);
  await logs.locator(".tr-head button.tr-btn-icon").click();
  await logs.locator("tbody .badge", { hasText: "DEBUG" }).waitFor();
  check("DEBUG 与 probe 并行，DEBUG 日志随刷新出现");

  // Another administrator turns it off; the status refresh picks that up.
  await admin("/logs/debug", { email: ALICE, deviceId: main.deviceId, enabled: false });
  await panel.locator("[data-debug-state]", { hasText: "未开启" }).waitFor({ timeout: 8000 });
  await admin("/logs/debug", { email: ALICE, deviceId: main.deviceId, enabled: true });
  await logs.locator(".tr-head button.tr-btn-icon").click();
  await panel.locator("[data-debug-state]", { hasText: "已下发" }).waitFor();
  check("DEBUG 状态刷新");

  let reads = 0;
  const countReads = (r) => { if (r.method() === "GET" && r.url().includes("/admin/api/logs/debug?")) reads++; };
  const setHidden = (hidden) => page.evaluate((value) => {
    Object.defineProperty(document, "hidden", { configurable: true, get: () => value });
    document.dispatchEvent(new Event("visibilitychange"));
  }, hidden);
  await setHidden(true);
  await delay(300);
  page.on("request", countReads);
  await admin("/logs/debug", { email: ALICE, deviceId: main.deviceId, enabled: false });
  await delay(11_000); // Two polling intervals.
  assert.equal(reads, 0, "DEBUG was polled while the tab was hidden");
  await setHidden(false);
  await panel.locator("[data-debug-state]", { hasText: "未开启" }).waitFor({ timeout: 3000 });
  await delay(300);
  assert.equal(reads, 1, "coming back reads the setting once");
  await panel.locator("[data-debug=on]").click();
  await panel.locator("[data-debug-state]", { hasText: "已下发" }).waitFor();
  for (let i = 0; i < 3; i++) { await setHidden(true); await setHidden(false); await delay(100); }
  reads = 0;
  await delay(11_000);
  assert.ok(reads >= 1 && reads <= 3, `expected one poller after hiding repeatedly, saw ${reads} reads in 11 s`);
  page.off("request", countReads);
  check("标签页隐藏时不轮询 DEBUG，恢复后刷新一次且只有一个定时器");

  /* Device errors and timeout. */
  for (const [error, expected] of [["failed", "设备未能执行诊断"], ["busy", "正在执行另一项诊断"], ["inactive", "隧道未连接"], ["revision", "不是当前发布的配置版本"], ["unsupported", "不支持远程诊断"]]) {
    main.answer = () => ({ error });
    await click("current");
    has(await settled(), expected);
  }
  check("设备报错各类提示");
  main.answer = () => null;
  await click("dns");
  has(await settled(30_000), "设备未在限定时间内响应");
  check("超时（服务端 20 秒）");

  /* The connection is replaced while a probe is pending. */
  main.answer = async () => { main.answer = undefined; await main.connect(); return null; };
  await click("dns");
  has(await settled(), "本次结果已丢弃");
  check("会话连接被替换");

  /* One device's results never show on another. */
  await use(second);
  has(await panel.innerText(), "尚未执行诊断", "DEBUG 未开启", "第二台平板");
  await click("dns");
  has(await settled(), "12 毫秒");
  assert.equal(main.commands.filter((c) => c.kind === "dns").length, second.commands.length + 3);
  await use(main);
  has(await panel.locator("[aria-live]").innerText(), "本次结果已丢弃");
  check("单设备切换");

  for (const [d, expected] of [[legacy, "不支持远程诊断"], [offline, "设备离线"], [stale, "不是当前发布的配置版本"], [idle, "隧道未连接"], [bob, "尚无已发布的配置"]]) {
    await use(d);
    await click("health");
    text = await settled();
    has(text, expected);
    lacks(text, "请确认设备在线");
  }
  await shot("zh-no-config", panel);
  check("旧端、离线、版本不符、未连接、无配置");
  await use(legacy);
  await panel.locator("[data-debug=on]").click();
  await panel.locator("[data-debug-state]", { hasText: "等待设备上线" }).waitFor();
  check("旧端开启 DEBUG 显示等待");

  /* The device signs in again while a probe is pending. */
  await use(second);
  second.answer = async () => {
    second.answer = undefined;
    second.close();
    second.token = await login(ALICE, second.deviceId);
    await second.connect();
    return null;
  };
  await click("dns");
  has(await settled(), "本次结果已丢弃");
  await click("dns");
  has(await settled(), "12 毫秒");
  check("诊断中重新登录：旧结果丢弃，新会话可用");

  /* A quick sign-in the panel never saw as a revocation: a refresh tells the sessions apart. */
  await click("health");
  await settled();
  const input = panel.locator(".dg-node input");
  await input.fill("JP-02");
  const options2 = () => panel.locator("datalist option").count();
  assert.ok(await options2());
  await panel.locator("[data-debug=on]").click();
  await panel.locator("[data-debug-state]", { hasText: "已下发" }).waitFor();
  await page.locator('nav a[href="#/users"]').click();
  await page.locator('nav a[href="#/logs"]').click();
  await delay(500);
  has(await panel.locator("[aria-live]").innerText(), "87 毫秒");
  assert.equal(await input.inputValue(), "JP-02", "the same session keeps the selection");
  assert.ok(await options2());
  second.close();
  second.token = await login(ALICE, second.deviceId);
  await second.connect();
  await logs.locator(".tr-head button.tr-btn-icon").click();
  await panel.getByText("尚未执行诊断").waitFor();
  await panel.locator("[data-debug-state]", { hasText: "未开启" }).waitFor();
  lacks(await panel.innerText(), "87 毫秒", "设备已下线");
  assert.equal(await input.inputValue(), "", "the old selection survived the new session");
  assert.equal(await options2(), 0, "old node candidates survived the new session");
  check("未观察到撤销的快速重新登录：刷新后旧结果、候选与选择清空");

  /* Revoked elsewhere while the panel is open with results on screen. */
  await click("health");
  await settled();
  assert.equal((await admin("/devices/revoke", { email: ALICE, deviceId: second.deviceId })).status, 200);
  await click("dns");
  await panel.getByText("设备已下线，无法诊断").waitFor();
  text = await panel.innerText();
  lacks(text, "device not found", "毫秒", "DEBUG 未开启", "无法读取");
  assert.ok(await panel.locator("button[data-kind=dns]").isDisabled());
  assert.ok(await panel.locator("[data-debug=on]").isDisabled());
  check("撤销后旧面板（点击诊断时发现）");

  // Same, but noticed by the status refresh rather than a test.
  await use(main);
  await click("dns");
  await settled();
  assert.equal((await admin("/devices/revoke", { email: ALICE, deviceId: main.deviceId })).status, 200);
  await logs.locator(".tr-head button.tr-btn-icon").click();
  await panel.getByText("设备已下线，无法诊断").waitFor();
  await delay(500);
  text = await panel.innerText();
  lacks(text, "device not found", "没有有效会话", "毫秒", "已下发");
  await shot("zh-revoked", panel);
  check("撤销后旧面板（刷新时发现）");

  /* English, and narrow screens. */
  const third = await device(ALICE, "dev-third-008", "Galaxy 窄屏测试机-名称特别长用于换行检查");
  await third.connect();
  third.send({ type: "logs", entries: [
    { at: Date.now(), level: "error", module: "connection", code: "control_connect_failed", reason: "timeout" },
    { at: Date.now() - 1000, level: "warn", module: "network", code: "node_unhealthy", reason: "marked_down", node: LONG },
    { at: Date.now() - 2000, level: "warn", module: "network", code: "group_unhealthy", reason: "check_failed", group: "自动选择", node: "HK-01" },
  ] });
  await delay(300);
  await logs.locator(".tr-head button.tr-btn-icon").click();
  await use(third);
  await click("health");
  await settled();
  const overflow = async (what) => {
    const bad = await page.evaluate(() => {
      const wide = [...document.querySelectorAll("[data-page]:not([hidden]) :is(.dg, .dg *, .tr-tbl, .tr-tbl td, .tr-tbl .dev)")]
        .filter((el) => el.getClientRects().length && el.getBoundingClientRect().right > innerWidth + 1 && !el.closest("thead, datalist"))
        .map((el) => `${el.tagName}.${el.className}`);
      return { page: document.documentElement.scrollWidth - innerWidth, wide: wide.slice(0, 5) };
    });
    assert.deepEqual(bad, { page: 0, wide: [] }, `${what} overflows`);
  };
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    await delay(300);
    const alt = logs.locator("tbody .tr-alt-sm").first();
    await alt.waitFor();
    await overflow(`logs ${width}px zh`);
    const clipped = await logs.locator("tbody td.lg-code, tbody tr.tr-row td:nth-child(2)").evaluateAll((list) => list.filter((el) => el.scrollWidth > el.clientWidth).length);
    assert.equal(clipped, 0, `${width}px: a reason or device name is clipped`);
    await shot(`zh-logs-${width}`);
    await shot(`zh-rows-${width}`, logs.locator(".tr-tbl"));
  }
  await page.setViewportSize({ width: 390, height: 844 });
  const row = await logs.locator("tbody tr.tr-row", { hasText: "控制通道连接失败" }).first().innerText();
  console.log(`    ${row.replace(/\s+/g, " ")}`);
  has(row, "控制通道连接失败", "超时", "Galaxy");
  check("窄屏日志行含设备名与原因");

  const groupRow = logs.locator("tbody tr.tr-row", { hasText: "节点组健康异常" });
  has(await groupRow.innerText(), "节点组 自动选择", "告警成员 HK-01", "健康检查失败");
  has(await logs.locator("tbody tr.tr-row", { hasText: "节点健康异常" }).first().innerText(), `节点 ${LONG}`, "连续拨号失败");
  await groupRow.click();
  const detail = logs.locator("tr.tr-det");
  text = await detail.innerText();
  has(text, "节点组", "告警成员", "次数");
  lacks(text, "count");
  assert.deepEqual((await detail.locator("dt").allInnerTexts()).filter((k) => k === "node" || k === "group"), []);
  await overflow("health detail 390px zh");
  await shot("zh-health-logs-390", logs.locator(".tr-tbl"));
  await groupRow.click();
  check("健康告警：列表显示节点与组名，详情本地化");

  await page.setViewportSize({ width: 1280, height: 900 });
  await page.locator("[data-language=en]:visible").first().click();
  await use(third);
  text = await panel.innerText();
  has(text, "No health check recorded yet", "Not tested", "Marked down", "87 ms", "Too many results");
  await panel.locator(".dg-node input").fill(LONG);
  await click("node");
  has(await settled(), "142 ms");
  await click("download");
  has(await settled(), "Time limit reached");
  third.answer = () => ({ error: "failed" });
  await click("dns");
  has(await settled(), "The device could not run the diagnostic.");
  third.answer = undefined;
  await click("health");
  await settled();
  await shot("en-health", panel);
  await page.setViewportSize({ width: 390, height: 844 });
  await delay(300);
  await overflow("logs 390px en");
  const enGroup = logs.locator("tbody tr.tr-row", { hasText: "Proxy group unhealthy" });
  has(await enGroup.innerText(), "Proxy group 自动选择", "Affected member HK-01", "Health check failed");
  await enGroup.click();
  has(await logs.locator("tr.tr-det").innerText(), "Affected member", "Count");
  await overflow("health detail 390px en");
  await shot("en-logs-390");
  await enGroup.click();
  await shot("en-panel-390", panel);
  check("英文与小屏");

  /* Users found by their devices. Both accounts hold the same device ID under different names. */
  const shared = [await device(ALICE, "dev-shared-09", "客厅电视盒"), await device(BOB, "dev-shared-09", "书房笔记本")];
  for (const d of shared) await d.connect();
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.locator('nav a[href="#/users"]').click();
  const users = page.locator("[data-page=users]");
  const search = users.locator(".mg-search input");
  const listed = () => users.locator(".mg-uitem b").allInnerTexts();
  for (const [query, expected] of [["客厅电视", [ALICE]], ["书房", [BOB]], ["android 16", [ALICE, BOB]], ["GALAXY", [ALICE]], ["bob@", [BOB]], ["没有这台", []]]) {
    await search.fill(query);
    await users.locator(".mg-uitem b").nth(expected.length).waitFor({ state: "detached" });
    if (expected.length) await users.locator(".mg-uitem", { hasText: expected[0] }).waitFor();
    assert.deepEqual(await listed(), expected, `search "${query}"`);
  }
  for (const [query, email, own, other] of [["书房", BOB, "书房笔记本", "客厅电视盒"], ["客厅电视", ALICE, "客厅电视盒", "书房笔记本"]]) {
    await search.fill(query);
    await users.locator(".mg-uitem", { hasText: email }).click();
    await users.locator(".mg-uhead h2", { hasText: email }).waitFor();
    await users.locator(".mg-dev-name", { hasText: own }).waitFor();
    assert.equal(await users.locator(".mg-dev-name", { hasText: other }).count(), 0, "another account's device is listed");
    await shot(`en-users-search-${email.split("@")[0]}`);
  }
  await search.fill("");
  check("Users 按设备名与系统搜索，同设备 ID 的账号不串");

  /* The same panel inside a Users device row, then revoked from there. */
  await users.locator(".mg-uitem", { hasText: ALICE }).click();
  const tableRow = users.locator(".mg-table tbody tr", { hasText: "Galaxy" }).first();
  await tableRow.locator("button.mg-link").click();
  const embedded = users.locator(".mg-diag .dg");
  await embedded.waitFor();
  current = third.deviceId;
  await paced(embedded.locator("button[data-kind=health]"));
  await embedded.locator(".dg-table").waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await delay(300);
  await overflow("users 390px");
  const block = await embedded.locator(".dg-table td").first().evaluate((el) => [getComputedStyle(el).borderBottomWidth, getComputedStyle(el).paddingTop]);
  assert.deepEqual(block, ["0px", "2px"], "the Users table restyles the result blocks");
  await shot("en-users-390", embedded);
  await page.setViewportSize({ width: 1280, height: 900 });
  await tableRow.locator("button.danger").click();
  await page.locator("button[type=submit].danger:visible").click();
  await embedded.getByText("This device is signed out and cannot be tested").waitFor();
  lacks(await embedded.innerText(), "device not found", "87 ms");
  await page.locator('nav a[href="#/logs"]').click();
  await panel.getByText("This device is signed out and cannot be tested").waitFor();
  lacks(await panel.innerText(), "device not found", "87 ms", "Could not read");
  check("Users 页内撤销，Logs 旧面板同步");

  assert.deepEqual(problems, []);
  console.log("diagnostics acceptance passed");
}

try {
  await run();
} catch (e) {
  console.error(String(e?.stack ?? e).replaceAll(token, "[redacted]").replaceAll(password, "[redacted]"));
  process.exitCode = 1;
} finally {
  await cleanup();
}
