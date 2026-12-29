import type { Language } from "../shared";

/** [中文, English]. Kept apart from the other pages' tables so the panel can be embedded anywhere. */
const MESSAGES = {
  panel: ["设备诊断", "Device diagnostics"],
  "k.health": ["健康表", "Health table"],
  "k.node": ["单节点", "One node"],
  "k.all": ["全部节点", "All nodes"],
  "k.dns": ["固定 DNS", "Fixed DNS"],
  "k.current": ["当前代理", "Current proxy"],
  "k.download": ["下载测速", "Download test"],
  nodeName: ["节点名称", "Node name"],
  testNode: ["测试节点", "Test node"],
  manual: ["仅手动执行；下载测速会消耗设备少量流量。", "Runs only on request. The download test uses some of the device's data."],
  running: ["正在测试：{k}", "Running: {k}"],
  idle: ["尚未执行诊断", "No diagnostics run yet"],
  result: ["{k} · {t}", "{k} · {t}"],
  empty: ["设备未返回结果，客户端版本可能不支持此诊断", "The device returned no results. Its app version may not support this test."],
  timeout: ["等待超时。设备可能离线、版本较旧或仍在执行，请稍后再试。", "Timed out. The device may be offline, outdated or still working. Try again later."],
  invalid: ["服务器响应格式错误", "Invalid server response"],
  hint: ["请确认设备在线，且客户端版本支持诊断。", "Check that the device is online and its app supports diagnostics."],
  revoked: ["设备已下线，无法诊断", "This device is signed out and cannot be tested"],
  "c.node": ["节点", "Node"],
  "c.group": ["分组", "Group"],
  "c.protocol": ["协议", "Protocol"],
  "c.status": ["结果", "Result"],
  "c.latency": ["延迟", "Latency"],
  "c.speed": ["速度", "Speed"],
  "c.data": ["用量", "Data"],
  "c.checked": ["检测时间", "Checked"],
  "c.reason": ["原因", "Reason"],
  ok: ["正常", "OK"],
  fail: ["失败", "Failed"],
  ms: ["{n} 毫秒", "{n} ms"],
  debugOn: ["开启 DEBUG（10 分钟）", "Enable DEBUG (10 min)"],
  debugOff: ["关闭 DEBUG", "Disable DEBUG"],
  debugLeft: ["DEBUG 已开启，剩余约 {t}", "DEBUG on, about {t} left"],
  debugFail: ["DEBUG 设置失败：{m}", "Could not change DEBUG: {m}"],

  "lg.title": ["日志", "Logs"],
  "lg.count": ["{n} 条", "{n} entries"],
  "lg.levels": ["全部级别", "All levels"],
  "lg.level": ["级别", "Level"],
  "lg.module": ["模块", "Module"],
  "lg.code": ["代码", "Code"],
  "lg.time": ["时间", "Time"],
  "lg.user": ["用户", "User"],
  "lg.device": ["设备", "Device"],
  "lg.list": ["日志列表", "Log entries"],
  "lg.empty": ["该条件下没有日志。仅保留 WARN、ERROR 和临时 DEBUG。", "No matching logs. Only WARN, ERROR and temporary DEBUG are kept."],
  "lg.connectionId": ["连接标识", "Connection ID"],
  "lg.around": ["查看前后 5 分钟连接", "Connections ±5 min"],
  "lg.conns": ["回看连接", "View connections"],
  "lg.diagnose": ["诊断此设备", "Diagnose this device"],
  "lg.pick": ["选择用户和设备后可进行诊断", "Choose a user and a device to run diagnostics"],
  "lg.devicesFail": ["设备名称加载失败", "Could not load device names"],
  "lg.unnamed": ["未命名设备", "Unnamed device"],
  "lg.unknown": ["未知设备", "Unknown device"],
  "lg.since": ["{d} 登录", "signed in {d}"],
} as const;

export type MessageKey = keyof typeof MESSAGES;

export function t(lang: Language, key: MessageKey, params?: Record<string, string | number>): string {
  const text: string = MESSAGES[key][lang === "en" ? 1 : 0];
  return params ? text.replace(/\{(\w+)\}/g, (whole, name: string) => String(params[name] ?? whole)) : text;
}
