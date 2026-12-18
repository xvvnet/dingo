/* Dingo 管理台 · 配置编辑器 / Dingo admin · config editor
 * 经典脚本,无依赖。入口:window.mountEditor(container, {api, toast, confirm, users, language})
 * language: 'zh' | 'en'(缺省为 zh;'zh-CN'、'en-US' 等同样可用)。
 * 返回 cleanup 函数:
 *   cleanup()                      登出/会话失效:停止写入并删除本地草稿(原设计,不变)
 *   cleanup({ keepDraft: true })   切换语言重新挂载、或刷新页面之前调用:先把草稿完整写入
 *                                  sessionStorage 并保留,下一次挂载原样恢复(也不会再弹「beforeunload」提示)
 *   cleanup.setLanguage('en')      不重新挂载,原地切换语言(草稿、展开状态、焦点都保持)
 * 所有动态内容只通过 textContent / 属性写入 DOM,不使用 innerHTML。
 * 用户自定义的节点名、规则名、密码、YAML、配置值始终按原样显示,不会被翻译。
 */
(function () {
  'use strict';

  /* ───────────── 常量 ───────────── */
  var DRAFT_KEY = 'dingo.admin.config-draft.v1';
  var DEFAULT_PROBE = 'https://www.gstatic.com/generate_204';
  var RESERVED = { DIRECT: 1, REJECT: 1, GLOBAL: 1, MATCH: 1, 'REJECT-DROP': 1, PASS: 1 };
  /* 取值列表只存取值;显示文案走词典(前缀 nt. / gt. / bh. / st. / fm. / rt. / tab.) */
  var NODE_TYPES = ['anytls', 'hysteria2', 'socks5'];
  var GROUP_TYPES = ['fallback', 'url-test', 'load-balance'];
  var BEHAVIORS = ['domain', 'ipcidr', 'classical'];
  var SET_TYPES = ['inline', 'http'];
  var FORMATS = ['yaml', 'text', 'mrs'];
  /* MRS 是二进制规则集,只有域名 / IP 段两种类型能用 */
  var MRS_BEHAVIORS = { domain: 1, ipcidr: 1 };
  var RULE_TYPES = ['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6', 'GEOIP', 'RULE-SET'];
  var NO_RESOLVE_TYPES = { 'IP-CIDR': 1, 'IP-CIDR6': 1, GEOIP: 1, 'RULE-SET': 1 };
  var TABS = ['nodes', 'groups', 'sets', 'rules', 'publish'];
  var VALUE_PLACEHOLDER = {
    DOMAIN: 'www.example.com', 'DOMAIN-SUFFIX': 'example.com', 'DOMAIN-KEYWORD': 'example',
    'IP-CIDR': '10.0.0.0/8', 'IP-CIDR6': 'fd00::/8', GEOIP: 'CN'
  };
  /* 切换语言时「保留草稿」的交接标记(同一页面内,仅内存) */
  var HANDOFF = null;

  /* ───────────── 词典 ─────────────
   * 值为字符串({name} 占位)或函数 (p, t) => 字符串(处理复数、拼接)。
   * 引号:中文用「」,英文用弯引号 “ ”;省略号统一为 …;数字范围用 en dash。 */
  function pl(n, one, many) { return n === 1 ? one : many; }
  function basedFn(p, t) { return p.v > 0 ? t('verl', { v: p.v }) : t('blank'); }

  var ZH = {
    'title': '配置',
    'btn.preview': 'YAML 预览', 'btn.revert': '撤销修改', 'btn.save': '保存',
    'saving': '保存中…', 'loading': '加载中…', 'loadFailedShort': '未能加载',
    'ver': '版本 {v}', 'verl': '版本 {v}', 'unsaved': '尚未保存', 'blank': '空白配置', 'based': basedFn,
    'status.dirty': '有未保存的修改 · 基于{base}', 'status.saved': '已保存 · {label}',
    'issues': function (p) { return p.n + ' 个问题'; },
    'issues.jump': function (p) { return p.n + ' 个问题,点击定位'; },
    'issues.dot': '存在问题',
    'tabs.label': '配置分区',
    'tab.nodes': '节点', 'tab.groups': '代理组', 'tab.sets': '规则组', 'tab.rules': '规则', 'tab.publish': '发布',
    'req.failed': '请求失败', 'unnamed': '未命名',

    'nt.anytls': 'AnyTLS', 'nt.hysteria2': 'Hysteria2', 'nt.socks5': 'SOCKS5',
    'gt.fallback': '故障转移', 'gt.url-test': '自动测速', 'gt.load-balance': '负载均衡',
    'bh.domain': '域名', 'bh.ipcidr': 'IP 段', 'bh.classical': '经典',
    'st.inline': '内联', 'st.http': '远程',
    'fm.yaml': 'YAML', 'fm.text': '文本', 'fm.mrs': 'MRS',
    'rt.DOMAIN': '完整域名', 'rt.DOMAIN-SUFFIX': '域名后缀', 'rt.DOMAIN-KEYWORD': '域名关键词',
    'rt.IP-CIDR': 'IPv4 段', 'rt.IP-CIDR6': 'IPv6 段', 'rt.GEOIP': '国家地区', 'rt.RULE-SET': '规则组',
    'lb.node': '节点', 'lb.group': '代理组', 'lb.set': '规则组', 'lb.rule': '规则',
    'def.node': '节点', 'def.group': '代理组', 'def.set': '规则组', 'copy.suffix': ' 副本',
    'missing': '(不存在)',

    /* 横幅 */
    'bn.restored': function (p, t) {
      return '已恢复 ' + p.time + ' 的本地草稿(基于' + t('based', { v: p.base }) + ')。' +
        (p.base !== p.ver ? '服务器已更新到版本 ' + p.ver + ',保存时需要选择如何处理冲突。' : '');
    },
    'bn.discard': '放弃草稿',
    'bn.conflict': function (p, t) {
      return '配置已在别处更新到版本 ' + p.ver + '(你的修改基于' + t('based', { v: p.base }) + '),本次保存没有生效。';
    },
    'bn.loadLatest': '载入最新版本', 'bn.keepOverwrite': '保留我的修改并覆盖',
    'bn.saveFailed': '保存失败:{msg}', 'bn.retry': '重试',
    'bn.rebased': '已基于服务器版本 {v} 保留你的修改,保存时将覆盖该版本。',

    /* 校验:规则/规则组内容 */
    'v.rule.required': '请填写匹配内容',
    'v.noCommaSpace': '不能包含逗号或空白', 'v.noCommaNl': '不能包含逗号或换行', 'v.invisible': '含有不可见字符',
    'v.domain': '域名格式不正确', 'v.suffix': '域名格式不正确(无需以 . 开头)', 'v.keywordWs': '关键词不能含空白',
    'v.cidr4': '需要 IPv4 段,如 10.0.0.0/8', 'v.cidr6': '需要 IPv6 段,如 fd00::/8',
    'v.geoip': '需要两位国家/地区代码,如 CN',
    'v.payload.cidr': '需要 IP 段', 'v.payload.type': '类型不受支持',
    'v.payload.format': '格式应为 类型,内容[,no-resolve]',
    'v.payload.line': '第 {i} 条「{ln}」{e}', 'v.payload.more': '(另有 {n} 条有误)',
    'v.payload.empty': '至少填写一条内容',
    'v.format.mrs': 'MRS 格式仅支持「域名」或「IP 段」类型,不支持「经典」',
    /* 校验:名称 */
    'v.name.required': '请填写名称', 'v.name.long': '名称不能超过 64 个字符',
    'v.name.invisible': '名称含有不可见字符', 'v.name.reserved': '「{n}」是保留名称', 'v.name.dup': '名称重复',
    'v.name.used': '名称「{n}」已被使用',
    /* 校验:节点 */
    'v.server.required': '请填写服务器地址', 'v.server.bad': '服务器地址格式不正确',
    'v.port': '端口应为 1–65535 的整数', 'v.socksAuth': '用户名与密码需同时填写或同时留空',
    'v.password.required': '请填写密码', 'v.sni': 'SNI 格式不正确',
    'v.dialer.self': '不能指向自身', 'v.dialer.missing': '前置代理「{n}」不存在', 'v.dialer.cycle': '前置代理形成循环引用',
    /* 校验:代理组 */
    'v.members.empty': '至少添加一个成员', 'v.members.self': '不能包含自身',
    'v.members.missing': '成员「{n}」不存在', 'v.members.dup': '成员「{n}」重复', 'v.members.cycle': '成员之间形成循环引用',
    'v.probe.required': '请填写探测地址', 'v.probe.bad': '探测地址需以 http:// 或 https:// 开头',
    'v.probe.interval': '间隔应为 1–86400 秒',
    /* 校验:规则组 / 规则 */
    'v.setUrl.required': '请填写规则地址', 'v.setUrl.bad': '地址需以 http:// 或 https:// 开头',
    'v.setInterval': '更新间隔应为正整数(秒)',
    'v.ruleSet.select': '请选择规则组', 'v.ruleSet.missing': '规则组「{n}」不存在',
    'v.target.select': '请选择目标', 'v.target.missing': '目标「{n}」不存在',
    'v.fallback.missing': '兜底目标「{n}」不存在',

    /* 引用 / 删除 */
    'refs.updated': function (p) { return '已同步更新 ' + p.n + ' 处引用'; },
    'refs.list': function (o) {
      var p = [];
      if (o.groups) p.push(o.groups + ' 个代理组');
      if (o.nodes) p.push(o.nodes + ' 个节点的前置代理');
      if (o.rules) p.push(o.rules + ' 条规则');
      if (o.fallback) p.push('兜底规则');
      return p.join('、');
    },
    'refs.setRules': '{n} 条规则的规则组',
    'rm.confirmRefs': '删除「{name}」后,{list}中对它的引用将被清除,需要重新选择。继续吗?',
    'rm.confirm': '删除{label}「{name}」?', 'rm.confirmNoName': '删除{label}?',
    'rm.done': '已删除{label}',
    'moved': '已移到第 {n} 位,共 {total} 项',

    /* 通用控件 */
    'act.up': '上移', 'act.down': '下移', 'act.copy': '复制', 'act.del': '删除', 'act.close': '关闭',
    'f.name': '名称', 'f.namePh': '名称', 'f.setNamePh': '规则组名称',
    'f.type': '类型', 'f.server': '服务器', 'f.port': '端口',
    'f.username.opt': '用户名(可选)', 'f.password.opt': '密码(可选)', 'f.password': '密码',
    'f.dialer': '前置代理', 'f.none': '无', 'f.sni': 'SNI(可选)', 'f.sniPh': '默认使用服务器地址',
    'f.udp': 'UDP', 'f.skipCert': '跳过证书验证',
    'pw.show': '显示密码', 'pw.hide': '隐藏密码',
    'tg.nodes': '节点', 'tg.groups': '代理组', 'tg.builtin': '内置', 'tg.sets': '规则组',
    'via': '经 {n}',

    /* 节点 / 代理组 / 规则组 */
    'nodes.add': '添加 {type} 节点', 'nodes.empty': '还没有节点',
    'groups.add': '添加代理组', 'groups.empty': '还没有代理组',
    'g.url': '探测地址', 'g.interval': '探测间隔(秒)', 'g.members': '成员', 'g.membersOrder': '成员(按顺序优先)',
    'g.memberUp': '成员上移', 'g.memberDown': '成员下移', 'g.memberRemove': '移除成员',
    'g.addMember': '添加成员…', 'g.addMemberAria': '添加成员',
    'g.sub': function (p) { return p.n + ' 个成员'; },
    'sets.add': '添加规则组', 'sets.empty': '还没有规则组',
    's.behavior': '类型', 's.source': '来源', 's.url': '规则地址', 's.interval': '更新间隔(秒)',
    's.format': '格式', 's.payload': '内容',
    's.mrsReject': 'MRS 格式不支持「经典」类型,请先把类型改为域名或 IP 段', 's.mrsReset': 'MRS 不支持「经典」类型,格式已改回 YAML',
    's.count': function (p) { return p.n + ' 条,每行一条'; },
    's.sub.count': function (p) { return p.n + ' 条'; },
    's.sub.used': '{n} 条规则引用',

    /* 规则 */
    'rules.add': '添加规则', 'rules.filter': '筛选规则',
    'rules.empty': '还没有规则,未匹配的流量走兜底目标', 'rules.noMatch': '没有匹配的规则',
    'rules.fallback': '兜底', 'rules.restTraffic': '其余全部流量', 'rules.fallbackAria': '兜底目标',
    'r.gripTitle': '拖动排序(聚焦后可用 ↑ ↓)',
    'r.grip': '第 {i} 条规则,拖动或按方向键排序', 'r.type': '第 {i} 条规则类型',
    'r.set': '第 {i} 条规则的规则组', 'r.value': '第 {i} 条规则匹配内容', 'r.target': '第 {i} 条规则目标',
    'r.pickSet': '选择规则组', 'r.pickTarget': '选择目标', 'r.noResolve': '不先解析域名',

    /* 发布 */
    'pub.title': '发布版本', 'pub.previewSaved': '预览已保存版本',
    'pub.noSaved': '还没有已保存的配置,请先保存。',
    'pub.dirty': '有未保存的修改,发布的是已保存的版本 {v}。',
    'pub.savedIssues': '已保存的版本存在 {n} 个问题({msg}),服务器可能拒绝发布。',
    'pub.done': '已发布版本 {v} 给 {n} 个用户',
    'pub.usersFailed': '用户列表加载失败:{msg}', 'pub.usersLoading': '正在加载用户…',
    'pub.search': '搜索用户', 'pub.allAria': '全选当前列表', 'pub.all': '全选',
    'pub.selected': '已选 {n} / {total}',
    'pub.btn': '发布', 'pub.btnBusy': '发布中…', 'pub.btnN': '发布给 {n} 个用户',
    'pub.disabled': '已停用', 'pub.revision': '修订 {n}',
    'pub.noUsers': '还没有用户', 'pub.noMatch': '没有匹配的用户',
    'pub.list': function (p) {
      return p.emails.slice(0, 6).join('、') + (p.emails.length > 6 ? ' 等 ' + p.emails.length + ' 个用户' : '');
    },
    'pub.confirm': '确认将已保存的版本 {v} 发布给 {n} 个用户?\n\n{list}{note}',
    'pub.note': '\n\n注意:有未保存的修改不会被发布。',
    'pub.toast': '已发布给 {n} 个用户',
    /* 部署进度 */
    'dep.title': '部署进度', 'dep.sub': '版本 {v} · {n} 个用户', 'dep.refresh': '刷新', 'dep.loading': '正在获取设备状态…',
    'dep.updated': '更新于 {time}', 'dep.progress': '{a} / {n} 台设备已生效', 'dep.progressNone': '暂无设备可统计',
    'dep.online': '在线', 'dep.offlineDot': '离线', 'dep.noDevice': '尚无设备', 'dep.noDevices': '{n} 个用户暂无设备',
    'dep.s.applied': '已生效', 'dep.s.pending': '等待生效', 'dep.s.failed': '失败', 'dep.s.offline': '离线',
    'dep.s.superseded': '已被新版本取代', 'dep.s.unknown': '状态未知',
    'dep.st.connected': '已连接', 'dep.st.disconnected': '未连接', 'dep.st.connecting': '连接中', 'dep.st.disconnecting': '断开中', 'dep.st.error': '出错',
    'dep.target': '目标修订 {n}', 'dep.rev': '当前修订 {n}', 'dep.revNone': '修订未上报', 'dep.device': '设备 {id}', 'dep.deviceNone': '未知设备',
    'dep.seen': '最近在线 {ago}', 'dep.never': '尚未在线',
    'dep.legacy': '服务器没有返回目标修订,这些用户显示的是设备当前上报的状态。',
    'dep.unsupported': '此服务器不提供实时状态,无法显示部署进度。',
    'dep.failedReq': '获取实时状态失败:{msg}', 'dep.badData': '实时状态返回了无法识别的数据。', 'dep.stale': '(显示的是 {time} 的数据)',
    'dep.more': '另有 {n} 个用户未显示。', 'dep.allDone': '版本 {v} 已在全部在线设备生效',
    'dep.ago': function (p) {
      var n = p.s;
      return n < 5 ? '刚刚' : n < 60 ? n + ' 秒前' : n < 3600 ? Math.floor(n / 60) + ' 分钟前' : n < 86400 ? Math.floor(n / 3600) + ' 小时前' : Math.floor(n / 86400) + ' 天前';
    },

    /* 弹窗 / 预览 */
    'pv.title': 'YAML 预览', 'pv.titleSaved': '已保存版本 {v} · YAML', 'pv.aria': 'YAML 内容',
    'pv.generating': '正在生成…', 'pv.reveal': '显示密码',
    'pv.copy': '复制', 'pv.copyMasked': '复制(密码已隐藏)',
    'pv.copied': '已复制', 'pv.copiedMasked': '已复制(密码已隐藏)', 'pv.copyFailed': '复制失败,请手动选择文本',

    /* 加载 / 保存 / 撤销 */
    'ld.config': '正在加载配置…', 'ld.reload': '重新加载', 'ld.failed': '加载配置失败:{msg}',
    'ld.discardConfirm': '放弃本地草稿并载入服务器上的版本?',
    'rv.confirm': '撤销所有未保存的修改,回到已保存的版本 {v}?',
    'rv.confirmBlank': '撤销所有未保存的修改,回到空白配置?',
    'rv.done': '已撤销修改',
    'sv.done': '已保存,版本 {v}',
    'sv.doneIssues': function (p) { return '已保存,版本 ' + p.v + '(仍有 ' + p.n + ' 个问题)'; },
    'sv.takeConfirm': '放弃本地未保存的修改,载入服务器上的版本 {v}?'
  };

  var EN = {
    'title': 'Configuration',
    'btn.preview': 'YAML preview', 'btn.revert': 'Discard changes', 'btn.save': 'Save',
    'saving': 'Saving…', 'loading': 'Loading…', 'loadFailedShort': 'Couldn’t load',
    'ver': 'Version {v}', 'verl': 'version {v}', 'unsaved': 'Not saved yet', 'blank': 'a blank configuration', 'based': basedFn,
    'status.dirty': 'Unsaved changes · based on {base}', 'status.saved': 'Saved · {label}',
    'issues': function (p) { return p.n + ' ' + pl(p.n, 'issue', 'issues'); },
    'issues.jump': function (p) { return p.n + ' ' + pl(p.n, 'issue', 'issues') + ', click to jump'; },
    'issues.dot': 'Has issues',
    'tabs.label': 'Configuration sections',
    'tab.nodes': 'Nodes', 'tab.groups': 'Proxy groups', 'tab.sets': 'Rule sets', 'tab.rules': 'Rules', 'tab.publish': 'Publish',
    'req.failed': 'Request failed', 'unnamed': 'Unnamed',

    'nt.anytls': 'AnyTLS', 'nt.hysteria2': 'Hysteria2', 'nt.socks5': 'SOCKS5',
    'gt.fallback': 'Fallback', 'gt.url-test': 'URL test', 'gt.load-balance': 'Load balance',
    'bh.domain': 'Domain', 'bh.ipcidr': 'IP range', 'bh.classical': 'Classical',
    'st.inline': 'Inline', 'st.http': 'Remote',
    'fm.yaml': 'YAML', 'fm.text': 'Text', 'fm.mrs': 'MRS',
    'rt.DOMAIN': 'Exact domain', 'rt.DOMAIN-SUFFIX': 'Domain suffix', 'rt.DOMAIN-KEYWORD': 'Domain keyword',
    'rt.IP-CIDR': 'IPv4 range', 'rt.IP-CIDR6': 'IPv6 range', 'rt.GEOIP': 'Country / region', 'rt.RULE-SET': 'Rule set',
    'lb.node': 'node', 'lb.group': 'proxy group', 'lb.set': 'rule set', 'lb.rule': 'rule',
    'def.node': 'Node', 'def.group': 'Group', 'def.set': 'Rule set', 'copy.suffix': ' copy',
    'missing': ' (not found)',

    'bn.restored': function (p, t) {
      return 'Restored the local draft from ' + p.time + ' (based on ' + t('based', { v: p.base }) + ').' +
        (p.base !== p.ver ? ' The server has since moved to version ' + p.ver + '; you’ll choose how to resolve the conflict when you save.' : '');
    },
    'bn.discard': 'Discard draft',
    'bn.conflict': function (p, t) {
      return 'The configuration was updated elsewhere to version ' + p.ver + ' (your changes are based on ' + t('based', { v: p.base }) + '). This save didn’t go through.';
    },
    'bn.loadLatest': 'Load latest version', 'bn.keepOverwrite': 'Keep my changes and overwrite',
    'bn.saveFailed': 'Save failed: {msg}', 'bn.retry': 'Retry',
    'bn.rebased': 'Your changes are now based on server version {v}. Saving will overwrite that version.',

    'v.rule.required': 'Enter a match value',
    'v.noCommaSpace': 'Can’t contain commas or whitespace', 'v.noCommaNl': 'Can’t contain commas or line breaks',
    'v.invisible': 'Contains invisible characters',
    'v.domain': 'Invalid domain name', 'v.suffix': 'Invalid domain name (don’t start with a dot)',
    'v.keywordWs': 'Keyword can’t contain whitespace',
    'v.cidr4': 'Enter an IPv4 range, e.g. 10.0.0.0/8', 'v.cidr6': 'Enter an IPv6 range, e.g. fd00::/8',
    'v.geoip': 'Enter a two-letter country/region code, e.g. CN',
    'v.payload.cidr': 'Enter an IP range', 'v.payload.type': 'Unsupported type',
    'v.payload.format': 'Use the format TYPE,value[,no-resolve]',
    'v.format.mrs': 'The MRS format only supports the Domain or IP range behavior, not Classical',
    'v.payload.line': 'Line {i} “{ln}”: {e}', 'v.payload.more': ' ({n} more invalid)',
    'v.payload.empty': 'Add at least one entry',
    'v.name.required': 'Enter a name', 'v.name.long': 'Name can’t exceed 64 characters',
    'v.name.invisible': 'Name contains invisible characters', 'v.name.reserved': '“{n}” is a reserved name',
    'v.name.dup': 'Duplicate name', 'v.name.used': 'The name “{n}” is already in use',
    'v.server.required': 'Enter a server address', 'v.server.bad': 'Invalid server address',
    'v.port': 'Port must be an integer from 1 to 65535', 'v.socksAuth': 'Set both username and password, or leave both empty',
    'v.password.required': 'Enter a password', 'v.sni': 'Invalid SNI',
    'v.dialer.self': 'Can’t point to itself', 'v.dialer.missing': 'Dialer proxy “{n}” doesn’t exist',
    'v.dialer.cycle': 'Dialer proxy creates a circular reference',
    'v.members.empty': 'Add at least one member', 'v.members.self': 'Can’t include itself',
    'v.members.missing': 'Member “{n}” doesn’t exist', 'v.members.dup': 'Member “{n}” is duplicated',
    'v.members.cycle': 'Members form a circular reference',
    'v.probe.required': 'Enter a probe URL', 'v.probe.bad': 'Probe URL must start with http:// or https://',
    'v.probe.interval': 'Interval must be 1–86400 seconds',
    'v.setUrl.required': 'Enter a rule URL', 'v.setUrl.bad': 'URL must start with http:// or https://',
    'v.setInterval': 'Update interval must be a positive integer (seconds)',
    'v.ruleSet.select': 'Select a rule set', 'v.ruleSet.missing': 'Rule set “{n}” doesn’t exist',
    'v.target.select': 'Select a target', 'v.target.missing': 'Target “{n}” doesn’t exist',
    'v.fallback.missing': 'Fallback target “{n}” doesn’t exist',

    'refs.updated': function (p) { return 'Updated ' + p.n + ' ' + pl(p.n, 'reference', 'references'); },
    'refs.list': function (o) {
      var p = [];
      if (o.groups) p.push(o.groups + pl(o.groups, ' proxy group', ' proxy groups'));
      if (o.nodes) p.push(o.nodes + pl(o.nodes, ' node dialer proxy setting', ' node dialer proxy settings'));
      if (o.rules) p.push(o.rules + pl(o.rules, ' rule', ' rules'));
      if (o.fallback) p.push('the fallback rule');
      return p.join(', ');
    },
    'refs.setRules': function (p) { return p.n + pl(p.n, ' rule', ' rules'); },
    'rm.confirmRefs': 'Deleting “{name}” will clear references to it in {list}. You’ll need to choose new ones. Continue?',
    'rm.confirm': 'Delete {label} “{name}”?', 'rm.confirmNoName': 'Delete this {label}?',
    'rm.done': 'Deleted {label}',
    'moved': 'Moved to position {n} of {total}',

    'act.up': 'Move up', 'act.down': 'Move down', 'act.copy': 'Duplicate', 'act.del': 'Delete', 'act.close': 'Close',
    'f.name': 'Name', 'f.namePh': 'Name', 'f.setNamePh': 'Rule set name',
    'f.type': 'Type', 'f.server': 'Server', 'f.port': 'Port',
    'f.username.opt': 'Username (optional)', 'f.password.opt': 'Password (optional)', 'f.password': 'Password',
    'f.dialer': 'Dialer proxy', 'f.none': 'None', 'f.sni': 'SNI (optional)', 'f.sniPh': 'Defaults to the server address',
    'f.udp': 'UDP', 'f.skipCert': 'Skip certificate verification',
    'pw.show': 'Show password', 'pw.hide': 'Hide password',
    'tg.nodes': 'Nodes', 'tg.groups': 'Proxy groups', 'tg.builtin': 'Built-in', 'tg.sets': 'Rule sets',
    'via': 'via {n}',

    'nodes.add': 'Add {type} node', 'nodes.empty': 'No nodes yet',
    'groups.add': 'Add proxy group', 'groups.empty': 'No proxy groups yet',
    'g.url': 'Probe URL', 'g.interval': 'Probe interval (s)', 'g.members': 'Members', 'g.membersOrder': 'Members (in priority order)',
    'g.memberUp': 'Move member up', 'g.memberDown': 'Move member down', 'g.memberRemove': 'Remove member',
    'g.addMember': 'Add member…', 'g.addMemberAria': 'Add member',
    'g.sub': function (p) { return p.n + pl(p.n, ' member', ' members'); },
    'sets.add': 'Add rule set', 'sets.empty': 'No rule sets yet',
    's.behavior': 'Behavior', 's.source': 'Source', 's.url': 'Rule URL', 's.interval': 'Update interval (s)',
    's.format': 'Format', 's.payload': 'Entries',
    's.mrsReject': 'MRS can’t be used with the Classical behavior. Set the behavior to Domain or IP range first.', 's.mrsReset': 'MRS doesn’t support the Classical behavior; format switched back to YAML',
    's.count': function (p) { return p.n + pl(p.n, ' entry', ' entries') + ', one per line'; },
    's.sub.count': function (p) { return p.n + pl(p.n, ' entry', ' entries'); },
    's.sub.used': function (p) { return 'used by ' + p.n + pl(p.n, ' rule', ' rules'); },

    'rules.add': 'Add rule', 'rules.filter': 'Filter rules',
    'rules.empty': 'No rules yet. Unmatched traffic goes to the fallback target.', 'rules.noMatch': 'No matching rules',
    'rules.fallback': 'Fallback', 'rules.restTraffic': 'All other traffic', 'rules.fallbackAria': 'Fallback target',
    'r.gripTitle': 'Drag to reorder (or use ↑ ↓ when focused)',
    'r.grip': 'Rule {i}: drag or use arrow keys to reorder', 'r.type': 'Rule {i} type',
    'r.set': 'Rule {i} rule set', 'r.value': 'Rule {i} match value', 'r.target': 'Rule {i} target',
    'r.pickSet': 'Select rule set', 'r.pickTarget': 'Select target', 'r.noResolve': 'Don’t resolve the domain first',

    'pub.title': 'Publish a version', 'pub.previewSaved': 'Preview saved version',
    'pub.noSaved': 'There’s no saved configuration yet. Save first.',
    'pub.dirty': 'You have unsaved changes. Publishing sends the saved version {v}.',
    'pub.savedIssues': function (p) {
      return 'The saved version has ' + p.n + ' ' + pl(p.n, 'issue', 'issues') + ' (' + p.msg + '). The server may reject publishing.';
    },
    'pub.done': function (p) { return 'Published version ' + p.v + ' to ' + p.n + ' ' + pl(p.n, 'user', 'users'); },
    'pub.usersFailed': 'Couldn’t load users: {msg}', 'pub.usersLoading': 'Loading users…',
    'pub.search': 'Search users', 'pub.allAria': 'Select all in the current list', 'pub.all': 'Select all',
    'pub.selected': '{n} of {total} selected',
    'pub.btn': 'Publish', 'pub.btnBusy': 'Publishing…',
    'pub.btnN': function (p) { return 'Publish to ' + p.n + ' ' + pl(p.n, 'user', 'users'); },
    'pub.disabled': 'Disabled', 'pub.revision': 'Revision {n}',
    'pub.noUsers': 'No users yet', 'pub.noMatch': 'No matching users',
    'pub.list': function (p) {
      return p.emails.slice(0, 6).join(', ') + (p.emails.length > 6 ? ', and ' + (p.emails.length - 6) + ' more' : '');
    },
    'pub.confirm': function (p) {
      return 'Publish saved version ' + p.v + ' to ' + p.n + ' ' + pl(p.n, 'user', 'users') + '?\n\n' + p.list + p.note;
    },
    'pub.note': '\n\nNote: unsaved changes won’t be published.',
    'pub.toast': function (p) { return 'Published to ' + p.n + ' ' + pl(p.n, 'user', 'users'); },
    /* Deployment progress */
    'dep.title': 'Deployment progress', 'dep.sub': function (p) { return 'Version ' + p.v + ' · ' + p.n + ' ' + pl(p.n, 'user', 'users'); },
    'dep.refresh': 'Refresh', 'dep.loading': 'Fetching device status…',
    'dep.updated': 'Updated {time}',
    'dep.progress': function (p) { return p.a + ' of ' + p.n + ' ' + pl(p.n, 'device', 'devices') + ' applied'; },
    'dep.progressNone': 'No devices to track yet',
    'dep.online': 'Online', 'dep.offlineDot': 'Offline', 'dep.noDevice': 'No devices yet',
    'dep.noDevices': function (p) { return p.n + ' ' + pl(p.n, 'user has', 'users have') + ' no devices'; },
    'dep.s.applied': 'Applied', 'dep.s.pending': 'Pending', 'dep.s.failed': 'Failed', 'dep.s.offline': 'Offline',
    'dep.s.superseded': 'Superseded', 'dep.s.unknown': 'Unknown',
    'dep.st.connected': 'Connected', 'dep.st.disconnected': 'Disconnected', 'dep.st.connecting': 'Connecting', 'dep.st.disconnecting': 'Disconnecting', 'dep.st.error': 'Error',
    'dep.target': 'Target revision {n}', 'dep.rev': 'On revision {n}', 'dep.revNone': 'Revision not reported', 'dep.device': 'Device {id}', 'dep.deviceNone': 'Unknown device',
    'dep.seen': 'Last seen {ago}', 'dep.never': 'Never seen',
    'dep.legacy': 'The server didn’t report target revisions, so these users show each device’s currently reported status.',
    'dep.unsupported': 'This server doesn’t provide live status, so deployment progress isn’t available.',
    'dep.failedReq': 'Couldn’t fetch live status: {msg}', 'dep.badData': 'Live status returned data in an unexpected format.', 'dep.stale': '(showing data from {time})',
    'dep.more': function (p) { return p.n + ' more ' + pl(p.n, 'user isn’t', 'users aren’t') + ' shown.'; },
    'dep.allDone': 'Version {v} is applied on every online device',
    'dep.ago': function (p) {
      var n = p.s;
      return n < 5 ? 'just now' : n < 60 ? n + 's ago' : n < 3600 ? Math.floor(n / 60) + 'm ago' : n < 86400 ? Math.floor(n / 3600) + 'h ago' : Math.floor(n / 86400) + 'd ago';
    },

    'pv.title': 'YAML preview', 'pv.titleSaved': 'Saved version {v} · YAML', 'pv.aria': 'YAML content',
    'pv.generating': 'Generating…', 'pv.reveal': 'Show passwords',
    'pv.copy': 'Copy', 'pv.copyMasked': 'Copy (passwords hidden)',
    'pv.copied': 'Copied', 'pv.copiedMasked': 'Copied (passwords hidden)', 'pv.copyFailed': 'Copy failed. Select the text manually.',

    'ld.config': 'Loading configuration…', 'ld.reload': 'Reload', 'ld.failed': 'Couldn’t load the configuration: {msg}',
    'ld.discardConfirm': 'Discard the local draft and load the server version?',
    'rv.confirm': 'Discard all unsaved changes and return to saved version {v}?',
    'rv.confirmBlank': 'Discard all unsaved changes and return to the blank configuration?',
    'rv.done': 'Changes discarded',
    'sv.done': 'Saved as version {v}',
    'sv.doneIssues': function (p) { return 'Saved as version ' + p.v + ' (' + p.n + ' ' + pl(p.n, 'issue', 'issues') + ' remaining)'; },
    'sv.takeConfirm': 'Discard your unsaved changes and load server version {v}?'
  };
  var DICT = { zh: ZH, en: EN };

  function normLang(v) { return /^en/i.test(typeof v === 'string' ? v : '') ? 'en' : 'zh'; }
  function makeT(lang) {
    var d = DICT[lang] || ZH;
    function t(key, p) {
      var s = d[key];
      if (s === undefined) s = ZH[key];
      if (s === undefined) return key;
      p = p || {};
      if (typeof s === 'function') return s(p, t);
      /* 函数式替换:用户内容里即使含有 $& 或 {x} 也原样输出 */
      return s.replace(/\{(\w+)\}/g, function (m, k) { return p[k] === undefined ? m : String(p[k]); });
    }
    t.lang = lang;
    return t;
  }
  function optLabel(t, list, prefix, v) { return list.indexOf(v) >= 0 ? t(prefix + v) : v; }
  function optPairs(t, list, prefix) { return list.map(function (v) { return [v, t(prefix + v)]; }); }

  /* ───────────── 样式 ───────────── */
  var CSS = [
    '.dgx{--bg:#f7f7f8;--ink:#1d1d20;--mut:#74747d;--line:#e5e5e9;--line2:#d9d9e0;--panel:#fff;--acc:#ed5b34;--acc2:#d94d27;--accs:#fdeee9;',
    '--blue:#2f6fdb;--blues:#eaf0fc;--red:#cf3b33;--reds:#fdeceb;--green:#2f8f5b;--r:10px;--tw:204px;',
    'font:13px/1.45 -apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Hiragino Sans GB","Helvetica Neue",system-ui,sans-serif;color:var(--ink);-webkit-font-smoothing:antialiased;text-align:left}',
    '.dgx.en{--tw:236px}',
    '.dgx *,.dgx *::before,.dgx *::after{box-sizing:border-box}',
    '.dgx-main{container-type:inline-size;min-width:0}',
    '.dgx button,.dgx input,.dgx select,.dgx textarea{font:inherit;color:inherit}',
    '.dgx [hidden]{display:none!important}',
    '.dgx-mono{font-family:ui-monospace,"SF Mono",SFMono-Regular,Menlo,monospace;font-size:12px}',
    '.dgx-sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}',
    /* 头部 */
    '.dgx-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:14px}',
    '.dgx-title{margin:0;font-size:22px;line-height:1.2;font-weight:650;letter-spacing:-.01em}',
    '.dgx-status{display:flex;align-items:center;gap:8px;margin-top:6px;color:var(--mut);font-size:12px;flex-wrap:wrap}',
    '.dgx-dot{width:7px;height:7px;border-radius:50%;background:var(--green);flex:none;transition:background .2s}',
    '.dgx-dot.dirty{background:var(--acc)}.dgx-dot.busy{background:var(--blue);animation:dgx-pulse 1s ease-in-out infinite}',
    '@keyframes dgx-pulse{50%{opacity:.35}}',
    '.dgx-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}',
    '.dgx-pill{border:0;background:var(--accs);color:var(--acc2);border-radius:999px;padding:2px 9px;font-size:12px;font-weight:550;cursor:pointer}',
    '.dgx-pill:hover{background:#fbe0d8}',
    /* 按钮 */
    '.dgx-btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;height:32px;padding:0 13px;border-radius:8px;border:1px solid var(--line2);background:#fff;cursor:pointer;font-weight:500;white-space:nowrap;transition:background .15s,border-color .15s,color .15s,box-shadow .15s}',
    '.dgx-btn:hover:not(:disabled){background:#f3f3f6}',
    '.dgx-btn:disabled{opacity:.45;cursor:default}',
    '.dgx-btn.pri{background:var(--acc);border-color:var(--acc);color:#fff;box-shadow:0 1px 2px rgba(237,91,52,.3)}',
    '.dgx-btn.pri:hover:not(:disabled){background:var(--acc2);border-color:var(--acc2)}',
    '.dgx-btn.sm{height:28px;padding:0 10px;font-size:12px}',
    '.dgx-btn.blue{color:var(--blue);border-color:#c9d8f5;background:#fff}.dgx-btn.blue:hover:not(:disabled){background:var(--blues)}',
    '.dgx-ib{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:7px;border:0;background:transparent;color:var(--mut);cursor:pointer;flex:none;transition:background .15s,color .15s}',
    '.dgx-ib:hover:not(:disabled){background:#efeff2;color:var(--ink)}.dgx-ib:disabled{opacity:.3;cursor:default}',
    '.dgx-ib.del:hover:not(:disabled){background:var(--reds);color:var(--red)}',
    '.dgx svg{width:15px;height:15px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;flex:none}',
    '.dgx :focus-visible{outline:2px solid var(--blue);outline-offset:1px}',
    /* 横幅 */
    '.dgx-banner{display:flex;gap:10px;align-items:flex-start;padding:10px 12px;border-radius:var(--r);margin-bottom:12px;border:1px solid;font-size:12.5px}',
    '.dgx-banner.info{background:var(--blues);border-color:#cddcf7;color:#1f4a9a}',
    '.dgx-banner.warn{background:var(--accs);border-color:#f7cfc2;color:#9a3516}',
    '.dgx-banner.err{background:var(--reds);border-color:#f3c7c4;color:#9b2620}',
    '.dgx-banner .t{flex:1;min-width:0;overflow-wrap:anywhere}.dgx-banner .a{display:flex;gap:6px;flex-wrap:wrap}',
    /* 标签页 */
    '.dgx-tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);margin-bottom:16px;overflow-x:auto}',
    '.dgx-tab{position:relative;border:0;background:transparent;padding:9px 14px;cursor:pointer;color:var(--mut);font-weight:500;display:flex;align-items:center;gap:6px;white-space:nowrap;border-radius:8px 8px 0 0}',
    '.dgx-tab:hover{color:var(--ink)}',
    '.dgx-tab[aria-selected=true]{color:var(--ink)}',
    '.dgx-tab[aria-selected=true]::after{content:"";position:absolute;left:10px;right:10px;bottom:-1px;height:2px;border-radius:2px;background:var(--acc)}',
    '.dgx-cnt{font-size:11px;min-width:18px;padding:0 5px;text-align:center;border-radius:999px;background:#ececf0;color:var(--mut);font-variant-numeric:tabular-nums}',
    '.dgx-tab[aria-selected=true] .dgx-cnt{background:var(--accs);color:var(--acc2)}',
    '.dgx-bad{width:6px;height:6px;border-radius:50%;background:var(--red);flex:none}',
    /* 工具条 */
    '.dgx-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px}',
    '.dgx-bar .sp{flex:1}',
    '.dgx-empty{padding:34px 16px;text-align:center;color:var(--mut);border:1px dashed var(--line2);border-radius:var(--r);background:rgba(255,255,255,.5)}',
    /* 卡片 */
    '.dgx-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}',
    '.dgx-card{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);box-shadow:0 1px 0 rgba(0,0,0,.02);transition:border-color .15s,box-shadow .15s}',
    '.dgx-card:hover{border-color:var(--line2)}',
    '.dgx-rh{display:flex;align-items:center;gap:4px;padding:4px 6px 4px 4px}',
    '.dgx-rt{flex:1;min-width:0;display:flex;align-items:center;gap:10px;border:0;background:transparent;padding:6px 8px;border-radius:7px;cursor:pointer;text-align:left}',
    '.dgx-rt:hover{background:#fafafb}',
    '.dgx-chev{transition:transform .18s;color:var(--mut)}.dgx-rt[aria-expanded=true] .dgx-chev{transform:rotate(90deg)}',
    '.dgx-nm{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:46%}',
    '.dgx-nm.empty{color:var(--mut);font-weight:500}',
    '.dgx-sub{color:var(--mut);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;flex:1}',
    '.dgx-chip{display:inline-flex;align-items:center;height:20px;padding:0 7px;border-radius:6px;font-size:11px;font-weight:550;background:var(--blues);color:var(--blue);flex:none;white-space:nowrap}',
    '.dgx-chip.g{background:#efeff2;color:#55555d}.dgx-chip.o{background:var(--accs);color:var(--acc2)}',
    '.dgx-rb{margin:0 6px;padding:14px 12px 16px 36px;border-top:1px solid var(--line)}',
    '.dgx-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px 14px}',
    '.dgx-grid .wide{grid-column:1/-1}',
    '.dgx-f{display:flex;flex-direction:column;gap:5px;min-width:0}',
    '.dgx-l{font-size:12px;color:var(--mut);font-weight:500}',
    '.dgx-h{font-size:11.5px;color:var(--mut)}',
    '.dgx-in,.dgx-sel,.dgx-ta{width:100%;height:32px;border:1px solid var(--line2);border-radius:8px;background:#fff;padding:0 10px;transition:border-color .15s,box-shadow .15s;min-width:0}',
    '.dgx-sel{padding-right:26px;appearance:none;-webkit-appearance:none;background-image:url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' width=\'10\' height=\'6\' fill=\'none\' stroke=\'%2374747d\' stroke-width=\'1.6\' stroke-linecap=\'round\' stroke-linejoin=\'round\'%3E%3Cpath d=\'M1 1l4 4 4-4\'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 10px center}',
    '.dgx-ta{height:auto;min-height:120px;padding:8px 10px;resize:vertical;line-height:1.5}',
    '.dgx-in::placeholder,.dgx-ta::placeholder{color:#a9a9b2}',
    '.dgx-in:hover,.dgx-sel:hover,.dgx-ta:hover{border-color:#c4c4cd}',
    '.dgx-in:focus,.dgx-sel:focus,.dgx-ta:focus{outline:0;border-color:var(--blue);box-shadow:0 0 0 3px rgba(47,111,219,.16)}',
    '.dgx [aria-invalid=true]{border-color:var(--red)!important}',
    '.dgx [aria-invalid=true]:focus{box-shadow:0 0 0 3px rgba(207,59,51,.16)!important}',
    '.dgx-pw{position:relative}.dgx-pw .dgx-in{padding-right:34px}',
    '.dgx-pw .dgx-ib{position:absolute;right:2px;top:2px}',
    '.dgx-msgs{list-style:none;margin:8px 0 0;padding:0;color:var(--red);font-size:12px}',
    '.dgx-msgs:empty{display:none}.dgx-msgs li{display:flex;gap:6px;align-items:flex-start}.dgx-msgs li::before{content:"";width:5px;height:5px;margin-top:7px;border-radius:50%;background:currentColor;flex:none}',
    '.dgx-rowmsgs{padding:0 14px 10px 40px;margin:0}.dgx-rowmsgs:empty{display:none}',
    /* 开关 */
    '.dgx-chk{display:inline-flex;align-items:center;gap:8px;cursor:pointer;min-height:32px;user-select:none}',
    '.dgx-chk input{appearance:none;-webkit-appearance:none;width:30px;height:18px;border-radius:999px;background:#c9c9d1;position:relative;margin:0;cursor:pointer;transition:background .18s;flex:none}',
    '.dgx-chk input::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;box-shadow:0 1px 2px rgba(0,0,0,.25);transition:transform .18s}',
    '.dgx-chk input:checked{background:var(--acc)}.dgx-chk input:checked::after{transform:translateX(12px)}',
    '.dgx-chk input:focus-visible{outline:2px solid var(--blue);outline-offset:2px}',
    /* 成员 */
    '.dgx-mem{list-style:none;margin:0 0 8px;padding:0;display:flex;flex-direction:column;gap:4px}',
    '.dgx-mem li{display:flex;align-items:center;gap:6px;padding:3px 4px 3px 10px;border:1px solid var(--line);border-radius:8px;background:#fcfcfd}',
    '.dgx-mem .n{width:18px;color:var(--mut);font-variant-numeric:tabular-nums;font-size:12px}',
    '.dgx-mem .v{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
    '.dgx-mem .v.miss{color:var(--red)}',
    /* 规则行 */
    '.dgx-rule{display:grid;grid-template-columns:22px 28px var(--tw) minmax(140px,1.5fr) minmax(130px,1fr) 92px auto;align-items:center;gap:8px;padding:6px 8px 6px 4px;position:relative}',
    '.dgx-rule.drop-a::before,.dgx-rule.drop-b::after{content:"";position:absolute;left:8px;right:8px;height:2px;border-radius:2px;background:var(--blue)}',
    '.dgx-rule.drop-a::before{top:-6px}.dgx-rule.drop-b::after{bottom:-6px}',
    '.dgx-rule.dragging{opacity:.45}',
    '.dgx-grip{cursor:grab;color:#a9a9b2;width:22px;height:28px;border-radius:6px}.dgx-grip:hover:not(:disabled){color:var(--ink);background:#efeff2}.dgx-grip:disabled{cursor:default}',
    '.dgx-idx{color:var(--mut);font-variant-numeric:tabular-nums;text-align:right;font-size:12px}',
    '.dgx-ra{display:flex;gap:0;justify-content:flex-end}',
    '.dgx-nr{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--mut);cursor:pointer;user-select:none;white-space:nowrap}',
    '.dgx-nr input{margin:0;accent-color:var(--acc)}',
    '.dgx-rule.fix{background:linear-gradient(90deg,var(--blues),transparent 60%);grid-template-columns:22px 28px var(--tw) minmax(140px,1.5fr) minmax(130px,1fr) 92px auto}',
    '.dgx-rule .dgx-in,.dgx-rule .dgx-sel{height:30px}',
    '.dgx-sec{margin:18px 0 8px;font-size:12px;color:var(--mut);font-weight:600;letter-spacing:.02em}',
    '.dgx-rule-extra{display:flex;gap:16px;align-items:center;flex-wrap:wrap;padding:8px 14px}',
    /* 发布 */
    '.dgx-pane{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:16px}',
    '.dgx-pane+.dgx-pane{margin-top:12px}',
    '.dgx-ph{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px}',
    '.dgx-ph h3{margin:0;font-size:14px;font-weight:650}',
    '.dgx-ver{font-variant-numeric:tabular-nums;font-weight:650}',
    '.dgx-users{list-style:none;margin:0;padding:0;border:1px solid var(--line);border-radius:8px;max-height:340px;overflow:auto}',
    '.dgx-users li{border-bottom:1px solid var(--line)}.dgx-users li:last-child{border-bottom:0}',
    '.dgx-users label{display:flex;align-items:center;gap:10px;padding:8px 12px;cursor:pointer}',
    '.dgx-users label:hover{background:#fafafb}',
    '.dgx-users input{margin:0;width:15px;height:15px;accent-color:var(--acc);flex:none}',
    '.dgx-users .e{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
    '.dgx-users .r{color:var(--mut);font-size:12px;font-variant-numeric:tabular-nums}',
    '.dgx-users li.off .e{color:var(--mut)}',
    /* 部署进度 */
    '.dgx-dep .dgx-ph{margin-bottom:8px}.dgx-dep .dgx-sub{margin-left:auto}',
    '.dgx-bar2{height:6px;border-radius:999px;background:#ececf0;overflow:hidden;display:flex}',
    '.dgx-bar2 i{display:block;height:100%;transition:width .3s}.dgx-bar2 .a{background:var(--green)}.dgx-bar2 .f{background:var(--red)}.dgx-bar2 .p{background:var(--blue)}',
    '.dgx-dsum{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin:8px 0 12px;font-size:12.5px;color:var(--mut)}.dgx-dsum .m{flex:1;min-width:0}',
    '.dgx-chip.ok{background:#e9f6ef;color:#1d6b41}.dgx-chip.bad{background:var(--reds);color:#9b2620}',
    '.dgx-dl{list-style:none;margin:0;padding:0;border:1px solid var(--line);border-radius:8px;max-height:360px;overflow:auto}',
    '.dgx-dl>li{padding:8px 12px;border-bottom:1px solid var(--line)}.dgx-dl>li:last-child{border-bottom:0}',
    '.dgx-du{display:flex;align-items:center;gap:8px;min-width:0}.dgx-du .e{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:550}',
    '.dgx-du .r{color:var(--mut);font-size:12px;font-variant-numeric:tabular-nums;white-space:nowrap}',
    '.dgx-dd{display:flex;align-items:center;gap:8px;margin:5px 0 0 4px;font-size:12px;color:var(--mut);min-width:0;flex-wrap:wrap}',
    '.dgx-dd .i{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:14em}',
    '.dgx-dd .sp{flex:1}.dgx-od{width:7px;height:7px;border-radius:50%;background:#c4c4cb;flex:none}.dgx-od.on{background:var(--green)}',
    '.dgx-foot{display:flex;align-items:center;gap:12px;margin-top:12px;flex-wrap:wrap}.dgx-foot .sp{flex:1;color:var(--mut)}',
    '.dgx-note{padding:9px 12px;border-radius:8px;font-size:12.5px;margin-bottom:12px}',
    '.dgx-note.warn{background:var(--accs);color:#9a3516}.dgx-note.err{background:var(--reds);color:#9b2620}.dgx-note.ok{background:#e9f6ef;color:#1d6b41}',
    '.dgx-search{max-width:260px}',
    /* 弹窗 */
    '.dgx-ov{position:fixed;inset:0;z-index:2000;background:rgba(29,29,32,.38);-webkit-backdrop-filter:blur(3px);backdrop-filter:blur(3px);display:grid;place-items:center;padding:24px;animation:dgx-fade .15s ease-out}',
    '@keyframes dgx-fade{from{opacity:0}}@keyframes dgx-rise{from{opacity:0;transform:translateY(8px) scale(.985)}}',
    '.dgx-dlg{width:min(780px,100%);max-height:min(82vh,760px);display:flex;flex-direction:column;background:#fff;border-radius:14px;box-shadow:0 24px 70px rgba(0,0,0,.28),0 0 0 1px rgba(0,0,0,.06);animation:dgx-rise .2s cubic-bezier(.2,.8,.2,1)}',
    '.dgx-dh{display:flex;align-items:center;gap:10px;padding:14px 14px 12px 18px;border-bottom:1px solid var(--line)}',
    '.dgx-dh h2{margin:0;font-size:15px;font-weight:650;flex:1}',
    '.dgx-db{padding:14px 18px 18px;overflow:auto;min-height:120px}',
    '.dgx-pre{margin:0;padding:12px 14px;background:#fafafb;border:1px solid var(--line);border-radius:8px;overflow:auto;white-space:pre;tab-size:2;line-height:1.55;user-select:text}',
    '.dgx-spin{width:16px;height:16px;border-radius:50%;border:2px solid #d9d9e0;border-top-color:var(--blue);animation:dgx-rot .8s linear infinite;display:inline-block;vertical-align:-3px}',
    '@keyframes dgx-rot{to{transform:rotate(360deg)}}',
    '.dgx-load{display:flex;align-items:center;gap:10px;color:var(--mut);padding:40px 0;justify-content:center}',
    /* 窄屏 */
    '@container (max-width:760px){',
    '.dgx-rule{grid-template-columns:22px 28px minmax(0,1fr) auto;grid-template-areas:"g i t a" "g . v v" "g . w w" "g . n n"}',
    '.dgx-rule>.g{grid-area:g;align-self:start}.dgx-rule>.i{grid-area:i}.dgx-rule>.t{grid-area:t}.dgx-rule>.v{grid-area:v}.dgx-rule>.w{grid-area:w}.dgx-rule>.n{grid-area:n}.dgx-rule>.a{grid-area:a}',
    '.dgx-rule.fix{grid-template-columns:22px 28px minmax(0,1fr) auto}',
    '.dgx-nm{max-width:60%}.dgx-rb{padding-left:16px}.dgx-rowmsgs{padding-left:16px}',
    '}',
    '@media (prefers-reduced-motion:reduce){.dgx *,.dgx *::before,.dgx *::after{animation:none!important;transition:none!important}}'
  ].join('\n');

  /* ───────────── DOM 工具 ───────────── */
  var PROPS = { value: 1, checked: 1, disabled: 1, draggable: 1, hidden: 1, selected: 1 };
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (PROPS[k]) el[k] = v;
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
  }
  var ICONS = {
    chev: 'M6 3.5 10.5 8 6 12.5',
    up: 'M3.5 10 8 5.5 12.5 10',
    down: 'M3.5 6 8 10.5 12.5 6',
    trash: 'M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 8h5.8l.6-8M7 7v3.5M9 7v3.5',
    copy: 'M5.5 5.5h7v7h-7zM3.5 10.5v-7h7',
    plus: 'M8 3.5v9M3.5 8h9',
    eye: 'M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8zM8 9.8a1.8 1.8 0 1 0 0-3.6 1.8 1.8 0 0 0 0 3.6z',
    eyeoff: 'M2 2l12 12M6.4 4a6.6 6.6 0 0 1 1.6-.5c4 0 6.5 4.5 6.5 4.5a11 11 0 0 1-2 2.5M4.2 5.2A11 11 0 0 0 1.5 8S4 12.5 8 12.5a6 6 0 0 0 2.2-.4',
    x: 'M4 4l8 8M12 4l-8 8',
    grip: 'M6 3.5v.01M6 8v.01M6 12.5v.01M10 3.5v.01M10 8v.01M10 12.5v.01',
    check: 'M3 8.5 6.5 12 13 4.5'
  };
  function icon(name) {
    var s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    s.setAttribute('viewBox', '0 0 16 16');
    s.setAttribute('aria-hidden', 'true');
    var p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p.setAttribute('d', ICONS[name]);
    s.appendChild(p);
    return s;
  }
  function ibtn(name, label, onclick, extra) {
    var attrs = { type: 'button', class: 'dgx-ib' + (extra && extra.cls ? ' ' + extra.cls : ''), title: label, 'aria-label': label, onclick: onclick };
    if (extra) { for (var k in extra) if (k !== 'cls') attrs[k] = extra[k]; }
    return h('button', attrs, icon(name));
  }

  /* ───────────── 数据工具 ───────────── */
  var KEYS = new WeakMap();
  var keySeq = 0;
  function K(o) {
    var k = KEYS.get(o);
    if (!k) { k = ++keySeq; KEYS.set(o, k); }
    return k;
  }
  function str(v) { return typeof v === 'string' ? v : (v === null || v === undefined ? '' : String(v)); }
  function trim(v) { return str(v).trim(); }
  function arr(v) { return Array.isArray(v) ? v : []; }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  function toInt(v) {
    if (typeof v === 'number') return isFinite(v) ? v : 0;
    var s = trim(v);
    if (!s) return 0;
    var n = Number(s);
    return isFinite(n) ? n : 0;
  }

  function dict() { return Object.create(null); }

  function emptyConfig() { return { nodes: [], groups: [], ruleSets: [], rules: [], fallback: 'DIRECT', ipv6: false }; }

  /* 服务端数据 → 编辑用模型(保持对象身份,字段全量) */
  function normalize(c) {
    c = c && typeof c === 'object' ? c : {};
    return {
      nodes: arr(c.nodes).map(function (n) {
        n = n || {};
        var o = { name: str(n.name), type: str(n.type) || 'anytls', server: str(n.server), port: toInt(n.port) };
        ['password', 'username', 'sni', 'dialerProxy'].forEach(function (k) { if (n[k] !== undefined && n[k] !== null) o[k] = str(n[k]); });
        ['udp', 'skipCertVerify'].forEach(function (k) { if (typeof n[k] === 'boolean') o[k] = n[k]; });
        return o;
      }),
      groups: arr(c.groups).map(function (g) {
        g = g || {};
        return { name: str(g.name), type: str(g.type) || 'fallback', proxies: arr(g.proxies).map(str), url: str(g.url), interval: toInt(g.interval) };
      }),
      ruleSets: arr(c.ruleSets).map(function (s) {
        s = s || {};
        var o = { name: str(s.name), behavior: str(s.behavior) || 'domain', type: str(s.type) || 'inline' };
        if (o.type === 'http') {
          o.url = str(s.url); o.interval = toInt(s.interval); o.format = str(s.format) || 'yaml';
        } else {
          o.payload = arr(s.payload).map(str);
        }
        return o;
      }),
      rules: arr(c.rules).map(function (r) {
        r = r || {};
        var o = { type: str(r.type) || 'DOMAIN-SUFFIX', value: str(r.value), target: str(r.target) };
        if (r.noResolve === true) o.noResolve = true;
        return o;
      }),
      fallback: str(c.fallback) || 'DIRECT',
      ipv6: c.ipv6 === true
    };
  }

  /* 编辑模型 → 发送/比较用的干净对象(固定键序,去掉无关/空的可选键) */
  function serialize(c) {
    var out = { nodes: [], groups: [], ruleSets: [], rules: [], fallback: trim(c.fallback) || 'DIRECT', ipv6: !!c.ipv6 };
    c.nodes.forEach(function (n) {
      var o = { name: trim(n.name), type: n.type, server: trim(n.server), port: toInt(n.port) };
      var tls = n.type === 'anytls' || n.type === 'hysteria2';
      if (n.type === 'socks5' && trim(n.username)) o.username = trim(n.username);
      if (str(n.password)) o.password = n.password;
      if (tls && trim(n.sni)) o.sni = trim(n.sni);
      if (typeof n.udp === 'boolean') o.udp = n.udp;
      if (n.type === 'socks5' && trim(n.dialerProxy)) o.dialerProxy = trim(n.dialerProxy);
      if (tls && typeof n.skipCertVerify === 'boolean') o.skipCertVerify = n.skipCertVerify;
      out.nodes.push(o);
    });
    c.groups.forEach(function (g) {
      out.groups.push({ name: trim(g.name), type: g.type, proxies: g.proxies.map(trim), url: trim(g.url), interval: toInt(g.interval) });
    });
    c.ruleSets.forEach(function (s) {
      var o = { name: trim(s.name), behavior: s.behavior, type: s.type };
      if (s.type === 'http') { o.url = trim(s.url); o.interval = toInt(s.interval); o.format = s.format || 'yaml'; }
      else o.payload = arr(s.payload).map(trim).filter(Boolean);
      out.ruleSets.push(o);
    });
    c.rules.forEach(function (r) {
      var o = { type: r.type, value: trim(r.value), target: trim(r.target) };
      if (r.noResolve === true && NO_RESOLVE_TYPES[r.type]) o.noResolve = true;
      out.rules.push(o);
    });
    return out;
  }

  /* ───────────── 校验 ───────────── */
  function isIPv4(s) {
    var p = s.split('.');
    if (p.length !== 4) return false;
    return p.every(function (x) { return /^\d{1,3}$/.test(x) && Number(x) <= 255; });
  }
  function isIPv6(s) {
    if (!/^[0-9A-Fa-f:.]+$/.test(s) || s.indexOf(':') < 0) return false;
    var dbl = s.split('::');
    if (dbl.length > 2) return false;
    var head = dbl[0] ? dbl[0].split(':') : [];
    var tail = dbl.length === 2 && dbl[1] ? dbl[1].split(':') : [];
    var parts = head.concat(tail), count = 0;
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i];
      if (p.indexOf('.') >= 0) {
        var last = i === parts.length - 1 && (dbl.length === 1 || tail.length > 0);
        if (!last || !isIPv4(p)) return false;
        count += 2;
      } else {
        if (!/^[0-9A-Fa-f]{1,4}$/.test(p)) return false;
        count++;
      }
    }
    return dbl.length === 2 ? count <= 7 : count === 8;
  }
  var LABEL_RE = /^[\p{L}\p{N}_]([\p{L}\p{N}_-]*[\p{L}\p{N}_])?$/u;
  function isHostname(s) {
    if (!s || s.length > 253) return false;
    var parts = s.split('.');
    return parts.every(function (l) { return l.length > 0 && l.length <= 63 && LABEL_RE.test(l); });
  }
  function isHost(s) { return isIPv4(s) || isIPv6(s) || isHostname(s); }
  function isCidr4(s) {
    var i = s.indexOf('/');
    if (i < 0) return false;
    var m = s.slice(i + 1);
    return isIPv4(s.slice(0, i)) && /^\d{1,2}$/.test(m) && Number(m) <= 32;
  }
  function isCidr6(s) {
    var i = s.indexOf('/');
    if (i < 0) return false;
    var m = s.slice(i + 1);
    return isIPv6(s.slice(0, i)) && /^\d{1,3}$/.test(m) && Number(m) <= 128;
  }
  function isHttpUrl(s) {
    if (!/^https?:\/\//i.test(s) || /\s/.test(s)) return false;
    try { var u = new URL(s); return !!u.hostname; } catch (e) { return false; }
  }
  /* 返回错误文案(按 t 的语言),合法则返回 '' */
  function ruleValueError(type, v, t) {
    if (!v) return t('v.rule.required');
    if (/[,\s]/.test(v) && type !== 'DOMAIN-KEYWORD') return t('v.noCommaSpace');
    if (/[,\n\r]/.test(v)) return t('v.noCommaNl');
    if (/[\u0000-\u001f]/.test(v)) return t('v.invisible');
    switch (type) {
      case 'DOMAIN': return isHostname(v) ? '' : t('v.domain');
      case 'DOMAIN-SUFFIX': return isHostname(v) ? '' : t('v.suffix');
      case 'DOMAIN-KEYWORD': return /\s/.test(v) ? t('v.keywordWs') : '';
      case 'IP-CIDR': return isCidr4(v) ? '' : t('v.cidr4');
      case 'IP-CIDR6': return isCidr6(v) ? '' : t('v.cidr6');
      case 'GEOIP': return /^([A-Za-z]{2}|LAN)$/.test(v) ? '' : t('v.geoip');
    }
    return '';
  }
  function payloadLineError(behavior, line, t) {
    if (behavior === 'domain') {
      var d = line.replace(/^(\+\.|\*\.|\.)/, '');
      return isHostname(d) ? '' : t('v.domain');
    }
    if (behavior === 'ipcidr') return isCidr4(line) || isCidr6(line) ? '' : t('v.payload.cidr');
    var p = line.split(',').map(function (x) { return x.trim(); });
    var ty = p[0].toUpperCase();
    if (['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6', 'GEOIP'].indexOf(ty) < 0) return t('v.payload.type');
    if (p.length < 2 || p.length > 3 || (p.length === 3 && p[2].toLowerCase() !== 'no-resolve')) return t('v.payload.format');
    return ruleValueError(ty, p[1], t);
  }
  function nameError(name, t) {
    if (!name) return t('v.name.required');
    if (name.length > 64) return t('v.name.long');
    if (/[\u0000-\u001f\u007f]/.test(name)) return t('v.name.invisible');
    if (RESERVED[name.toUpperCase()]) return t('v.name.reserved', { n: name });
    return '';
  }

  function validate(cfg, t) {
    var res = { list: [], by: new Map(), tabs: { nodes: 0, groups: 0, sets: 0, rules: 0 } };
    function bad(tab, obj, field, msg) {
      var it = { tab: tab, obj: obj, field: field, msg: msg };
      res.list.push(it);
      res.tabs[tab]++;
      var a = res.by.get(obj);
      if (!a) { a = []; res.by.set(obj, a); }
      a.push(it);
    }
    var proxyCount = dict(), setCount = dict();
    cfg.nodes.forEach(function (n) { var k = trim(n.name); proxyCount[k] = (proxyCount[k] || 0) + 1; });
    cfg.groups.forEach(function (g) { var k = trim(g.name); proxyCount[k] = (proxyCount[k] || 0) + 1; });
    cfg.ruleSets.forEach(function (s) { var k = trim(s.name); setCount[k] = (setCount[k] || 0) + 1; });
    function hasProxy(n) { return proxyCount[n] > 0; }
    function checkName(tab, obj, name, counts) {
      var e = nameError(name, t);
      if (!e && counts[name] > 1) e = t('v.name.dup');
      if (e) bad(tab, obj, 'name', e);
    }

    cfg.nodes.forEach(function (n) {
      var name = trim(n.name);
      checkName('nodes', n, name, proxyCount);
      var server = trim(n.server);
      if (!server) bad('nodes', n, 'server', t('v.server.required'));
      else if (!isHost(server)) bad('nodes', n, 'server', t('v.server.bad'));
      var port = toInt(n.port);
      if (!(port >= 1 && port <= 65535 && Math.floor(port) === port)) bad('nodes', n, 'port', t('v.port'));
      if (n.type === 'socks5') {
        var u = trim(n.username), p = str(n.password);
        if (!!u !== !!p) bad('nodes', n, u ? 'password' : 'username', t('v.socksAuth'));
      } else if (!str(n.password)) {
        bad('nodes', n, 'password', t('v.password.required'));
      }
      if ((n.type === 'anytls' || n.type === 'hysteria2') && trim(n.sni) && !isHostname(trim(n.sni))) bad('nodes', n, 'sni', t('v.sni'));
      var d = n.type === 'socks5' ? trim(n.dialerProxy) : '';
      if (d) {
        if (d === name) bad('nodes', n, 'dialerProxy', t('v.dialer.self'));
        else if (!hasProxy(d)) bad('nodes', n, 'dialerProxy', t('v.dialer.missing', { n: d }));
      }
    });

    cfg.groups.forEach(function (g) {
      var name = trim(g.name);
      checkName('groups', g, name, proxyCount);
      if (!g.proxies.length) bad('groups', g, 'proxies', t('v.members.empty'));
      var seen = dict();
      g.proxies.forEach(function (m) {
        m = trim(m);
        if (m === name && name) bad('groups', g, 'proxies', t('v.members.self'));
        else if (!hasProxy(m)) bad('groups', g, 'proxies', t('v.members.missing', { n: m }));
        else if (seen[m]) bad('groups', g, 'proxies', t('v.members.dup', { n: m }));
        seen[m] = true;
      });
      var url = trim(g.url);
      if (!url) bad('groups', g, 'url', t('v.probe.required'));
      else if (!isHttpUrl(url)) bad('groups', g, 'url', t('v.probe.bad'));
      var iv = toInt(g.interval);
      if (!(iv >= 1 && iv <= 86400 && Math.floor(iv) === iv)) bad('groups', g, 'interval', t('v.probe.interval'));
    });

    /* 循环引用:节点前置代理 / 组成员构成的有向图 */
    var adj = dict();
    cfg.nodes.forEach(function (n) {
      var d = n.type === 'socks5' ? trim(n.dialerProxy) : '';
      if (d && hasProxy(d)) adj[trim(n.name)] = [d];
    });
    cfg.groups.forEach(function (g) {
      adj[trim(g.name)] = (adj[trim(g.name)] || []).concat(g.proxies.map(trim).filter(hasProxy));
    });
    var state = dict(), cyc = dict();
    (function () {
      function dfs(u, stack) {
        state[u] = 1; stack.push(u);
        (adj[u] || []).forEach(function (v) {
          if (state[v] === 1) { for (var j = stack.indexOf(v); j < stack.length; j++) cyc[stack[j]] = true; }
          else if (!state[v]) dfs(v, stack);
        });
        stack.pop(); state[u] = 2;
      }
      Object.keys(adj).forEach(function (k) { if (!state[k]) dfs(k, []); });
    })();
    cfg.nodes.forEach(function (n) {
      var name = trim(n.name);
      if (cyc[name] && trim(n.dialerProxy) !== name) bad('nodes', n, 'dialerProxy', t('v.dialer.cycle'));
    });
    cfg.groups.forEach(function (g) {
      var name = trim(g.name);
      if (cyc[name] && g.proxies.map(trim).indexOf(name) < 0) bad('groups', g, 'proxies', t('v.members.cycle'));
    });

    cfg.ruleSets.forEach(function (s) {
      var name = trim(s.name);
      checkName('sets', s, name, setCount);
      if (s.type === 'http') {
        var url = trim(s.url);
        if (!url) bad('sets', s, 'url', t('v.setUrl.required'));
        else if (!isHttpUrl(url)) bad('sets', s, 'url', t('v.setUrl.bad'));
        var iv = toInt(s.interval);
        if (!(iv >= 1 && Math.floor(iv) === iv)) bad('sets', s, 'interval', t('v.setInterval'));
        if (s.format === 'mrs' && !MRS_BEHAVIORS[s.behavior]) bad('sets', s, 'format', t('v.format.mrs'));
      } else {
        var lines = arr(s.payload).map(trim).filter(Boolean);
        if (!lines.length) bad('sets', s, 'payload', t('v.payload.empty'));
        var n = 0, first = '';
        lines.forEach(function (ln, i) {
          var e = payloadLineError(s.behavior, ln, t);
          if (e) { n++; if (!first) first = t('v.payload.line', { i: i + 1, ln: ln.length > 36 ? ln.slice(0, 36) + '…' : ln, e: e }); }
        });
        if (n) bad('sets', s, 'payload', first + (n > 1 ? t('v.payload.more', { n: n - 1 }) : ''));
      }
    });

    var targets = dict();
    cfg.nodes.concat(cfg.groups).forEach(function (x) { targets[trim(x.name)] = true; });
    targets.DIRECT = targets.REJECT = true;
    cfg.rules.forEach(function (r) {
      var v = trim(r.value);
      if (r.type === 'RULE-SET') {
        if (!v) bad('rules', r, 'value', t('v.ruleSet.select'));
        else if (!setCount[v]) bad('rules', r, 'value', t('v.ruleSet.missing', { n: v }));
      } else {
        var e = ruleValueError(r.type, v, t);
        if (e) bad('rules', r, 'value', e);
      }
      var tg = trim(r.target);
      if (!tg) bad('rules', r, 'target', t('v.target.select'));
      else if (!targets[tg]) bad('rules', r, 'target', t('v.target.missing', { n: tg }));
    });
    if (!targets[trim(cfg.fallback)]) bad('rules', cfg, 'fallback', t('v.fallback.missing', { n: trim(cfg.fallback) }));
    return res;
  }

  /* ───────────── 入口 ───────────── */
  window.mountEditor = function mountEditor(container, ctx) {
    ctx = ctx || {};
    var api = ctx.api;
    var alive = true;
    var cleanups = [];
    var lang = normLang(ctx.language);
    var t = makeT(lang);

    function toast(msg, kind) { try { if (ctx.toast) ctx.toast(msg, kind); } catch (e) { /* ignore */ } }
    function confirmAsk(msg) {
      if (ctx.confirm) return ctx.confirm(msg);
      return Promise.resolve(window.confirm(msg));
    }
    function errMsg(e) { return (e && e.message) ? String(e.message) : t('req.failed'); }
    function opts(list, prefix) { return optPairs(t, list, prefix); }

    /* 状态 */
    var S = {
      loading: true, loadError: '', tab: 'nodes',
      version: 0, base: 0, saved: emptyConfig(), savedJSON: '', draft: emptyConfig(),
      saving: false, banner: null, showAll: false, ruleFilter: '',
      sel: new Set(), userQuery: '', publishing: false, lastPublish: null, publishError: '',
      users: null, usersError: '', deploy: null
    };
    var V = validate(S.draft, t);
    var EXP = new WeakSet();
    var TOUCHED = new WeakMap();
    var REG = [];
    var focusReq = null;
    var persistTimer = 0;
    var modal = null;
    var POLL = { timer: 0, busy: false, req: 0, fails: 0, seq: 0, io: null };
    var depHost = null;

    /* 骨架 */
    container.textContent = '';
    var root = h('div', { class: 'dgx' + (lang === 'en' ? ' en' : ''), lang: lang === 'en' ? 'en' : 'zh-CN' });
    var styleEl = h('style');
    styleEl.textContent = CSS;
    var liveEl = h('div', { class: 'dgx-sr', role: 'status', 'aria-live': 'polite' });
    var main = h('div', { class: 'dgx-main' });
    var modalHost = h('div');
    var titleEl = h('h1', { class: 'dgx-title' }, t('title'));
    var statusDot = h('span', { class: 'dgx-dot' });
    var statusText = h('span');
    var issuePill = h('button', { type: 'button', class: 'dgx-pill', hidden: true, onclick: jumpToIssue });
    var btnPreview = h('button', { type: 'button', class: 'dgx-btn', onclick: function () { openPreview('draft'); } }, t('btn.preview'));
    var btnRevert = h('button', { type: 'button', class: 'dgx-btn', onclick: revert }, t('btn.revert'));
    var btnSave = h('button', { type: 'button', class: 'dgx-btn pri', onclick: save }, t('btn.save'));
    var head = h('div', { class: 'dgx-head' },
      h('div', null, titleEl, h('div', { class: 'dgx-status' }, statusDot, statusText, issuePill)),
      h('div', { class: 'dgx-actions' }, btnPreview, btnRevert, btnSave));
    var bannerHost = h('div');
    var tabsEl = h('div', { class: 'dgx-tabs', role: 'tablist', 'aria-label': t('tabs.label') });
    var panelEl = h('div', { class: 'dgx-panel', role: 'tabpanel', tabindex: '-1' });
    main.appendChild(head);
    main.appendChild(bannerHost);
    main.appendChild(tabsEl);
    main.appendChild(panelEl);
    root.appendChild(styleEl);
    root.appendChild(liveEl);
    root.appendChild(main);
    root.appendChild(modalHost);
    container.appendChild(root);

    function say(msg) { liveEl.textContent = ''; setTimeout(function () { if (alive) liveEl.textContent = msg; }, 30); }
    function isDirty() { return JSON.stringify(serialize(S.draft)) !== S.savedJSON; }
    function savedLabel() { return S.version > 0 ? t('ver', { v: S.version }) : t('unsaved'); }

    /* ── 草稿持久化(sessionStorage,与登录令牌同生命周期) ── */
    /* 草稿始终完整保存(含密码),这样同一会话内刷新、切换语言后可以原样恢复;
     * 登出/会话失效时 cleanup() 会整体删除,不会带到下一次登录。 */
    function persistNow() {
      clearTimeout(persistTimer); persistTimer = 0;
      if (!alive || S.loading || S.loadError) return null;
      try {
        if (!isDirty()) { sessionStorage.removeItem(DRAFT_KEY); return null; }
        var raw = JSON.stringify({ base: S.base, config: serialize(S.draft), at: Date.now() });
        sessionStorage.setItem(DRAFT_KEY, raw);
        return raw;
      } catch (e) { return null; /* 存储不可用时忽略 */ }
    }
    function schedulePersist() {
      clearTimeout(persistTimer);
      persistTimer = setTimeout(persistNow, 250);
    }
    function readDraft() {
      try {
        var raw = sessionStorage.getItem(DRAFT_KEY);
        if (!raw) return null;
        var d = JSON.parse(raw);
        if (!(d && d.config && typeof d.base === 'number')) return null;
        d.raw = raw;
        return d;
      } catch (e) { return null; }
    }
    function dropDraft() { try { sessionStorage.removeItem(DRAFT_KEY); } catch (e) { /* ignore */ } }

    function onBeforeUnload(e) {
      persistNow();
      if (isDirty()) { e.preventDefault(); e.returnValue = ''; return ''; }
    }
    function pageHide() { persistNow(); }
    function onVisibility() { if (document.visibilityState === 'hidden') persistNow(); syncPoll(); }
    function onKey(e) {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && (e.key === 's' || e.key === 'S')) {
        e.preventDefault();
        if (!modal) save();
      }
    }
    window.addEventListener('beforeunload', onBeforeUnload);
    window.addEventListener('pagehide', pageHide);
    document.addEventListener('visibilitychange', onVisibility);
    root.addEventListener('keydown', onKey);

    /* ── 变更通知 ── */
    function touch() {
      paintHead();
      paintIssues();
      schedulePersist();
    }
    function markTouched(obj, f) {
      var s = TOUCHED.get(obj);
      if (!s) { s = {}; TOUCHED.set(obj, s); }
      s[f] = true;
    }
    function isTouched(obj, f) { var s = TOUCHED.get(obj); return !!(s && s[f]); }

    /* ───────────── 头部 / 横幅 / 标签 ───────────── */
    function paintHead() {
      var dirty = !S.loading && !S.loadError && isDirty();
      statusDot.className = 'dgx-dot' + (S.saving ? ' busy' : dirty ? ' dirty' : '');
      statusText.textContent = S.loading ? t('loading') : S.loadError ? t('loadFailedShort')
        : S.saving ? t('saving')
        : dirty ? t('status.dirty', { base: t('based', { v: S.base }) })
        : t('status.saved', { label: savedLabel() });
      var ready = !S.loading && !S.loadError;
      btnSave.disabled = !ready || !dirty || S.saving;
      btnRevert.disabled = !ready || !dirty || S.saving;
      btnPreview.disabled = !ready;
      btnSave.textContent = S.saving ? t('saving') : t('btn.save');
      var n = ready ? V.list.length : 0;
      issuePill.hidden = !n;
      issuePill.textContent = t('issues', { n: n });
      issuePill.setAttribute('aria-label', t('issues.jump', { n: n }));
    }
    /* 横幅只保存「词典键 + 参数」,切换语言时按新语言重绘 */
    function setBanner(b) { S.banner = b; paintBanner(); }
    function paintBanner() {
      bannerHost.textContent = '';
      var b = S.banner;
      if (!b) return;
      var acts = h('div', { class: 'a' });
      (b.actions || []).forEach(function (a) {
        acts.appendChild(h('button', { type: 'button', class: 'dgx-btn sm', onclick: a.run }, t(a.k)));
      });
      bannerHost.appendChild(h('div', { class: 'dgx-banner ' + (b.kind || 'info'), role: b.kind === 'err' || b.kind === 'warn' ? 'alert' : 'status' },
        h('div', { class: 't' }, t(b.key, b.p)), acts));
    }
    function paintTabs() {
      tabsEl.textContent = '';
      TABS.forEach(function (key) {
        var sel = S.tab === key;
        var count = key === 'nodes' ? S.draft.nodes.length : key === 'groups' ? S.draft.groups.length
          : key === 'sets' ? S.draft.ruleSets.length : key === 'rules' ? S.draft.rules.length : null;
        var tab = h('button', {
          type: 'button', class: 'dgx-tab', role: 'tab', id: 'dgx-tab-' + key, 'aria-selected': sel ? 'true' : 'false',
          'aria-controls': 'dgx-panel', tabindex: sel ? '0' : '-1', 'data-t': key,
          onclick: function () { setTab(key); },
          onkeydown: function (e) { tabKey(e, key); }
        }, t('tab.' + key), count ? h('span', { class: 'dgx-cnt' }, String(count)) : null,
        V.tabs[key] ? h('span', { class: 'dgx-bad', title: t('issues', { n: V.tabs[key] }) }) : null);
        tabsEl.appendChild(tab);
      });
      panelEl.setAttribute('aria-labelledby', 'dgx-tab-' + S.tab);
      panelEl.id = 'dgx-panel';
    }
    function tabKey(e, key) {
      var i = TABS.indexOf(key), j = -1;
      if (e.key === 'ArrowRight') j = (i + 1) % TABS.length;
      else if (e.key === 'ArrowLeft') j = (i + TABS.length - 1) % TABS.length;
      else if (e.key === 'Home') j = 0;
      else if (e.key === 'End') j = TABS.length - 1;
      if (j < 0) return;
      e.preventDefault();
      setTab(TABS[j]);
      var el = tabsEl.querySelector('[data-t="' + TABS[j] + '"]');
      if (el) el.focus();
    }
    function setTab(key) {
      if (S.tab === key && panelEl.firstChild) return;
      S.tab = key;
      paintTabs();
      renderPanel();
    }
    function jumpToIssue() {
      S.showAll = true;
      var it = V.list[0];
      if (!it) return;
      if (S.tab !== it.tab) { S.tab = it.tab; paintTabs(); }
      if (it.obj && it.obj !== S.draft) EXP.add(it.obj);
      focusReq = it.obj && it.obj !== S.draft ? { k: K(it.obj), f: it.field } : { f: it.field, k: K(S.draft) };
      renderPanel();
    }

    /* ───────────── 校验绘制 ───────────── */
    function paintIssues() {
      V = validate(S.draft, t);
      REG.forEach(function (r) {
        var items = V.by.get(r.obj) || [];
        if (r.refresh) r.refresh();
        var shown = items.filter(function (i) { return S.showAll || isTouched(r.obj, i.field); });
        Object.keys(r.fields).forEach(function (f) {
          var bad = shown.some(function (i) { return i.field === f; });
          var el = r.fields[f];
          if (bad) el.setAttribute('aria-invalid', 'true'); else el.removeAttribute('aria-invalid');
        });
        var sig = shown.map(function (i) { return i.msg; }).join('\n');
        if (r.msgEl && r.msgEl._sig !== sig) {
          r.msgEl._sig = sig;
          r.msgEl.textContent = '';
          shown.forEach(function (i) { r.msgEl.appendChild(h('li', null, i.msg)); });
        }
        if (r.dot) r.dot.hidden = !items.length;
      });
      var counts = V.tabs;
      Array.prototype.forEach.call(tabsEl.querySelectorAll('.dgx-tab'), function (tb) {
        var k = tb.getAttribute('data-t'), dot = tb.querySelector('.dgx-bad');
        if (counts[k] && !dot) tb.appendChild(h('span', { class: 'dgx-bad', title: t('issues', { n: counts[k] }) }));
        else if (counts[k] && dot) dot.setAttribute('title', t('issues', { n: counts[k] }));
        else if (!counts[k] && dot) tb.removeChild(dot);
      });
      var ready = !S.loading && !S.loadError;
      issuePill.hidden = !ready || !V.list.length;
      issuePill.textContent = t('issues', { n: V.list.length });
      issuePill.setAttribute('aria-label', t('issues.jump', { n: V.list.length }));
    }
    function reg(obj, extra) {
      var r = { obj: obj, fields: {}, msgEl: null, dot: null };
      if (extra) for (var k in extra) r[k] = extra[k];
      REG.push(r);
      return r;
    }

    /* ───────────── 表单控件 ───────────── */
    function bindField(r, obj, f, el) {
      r.fields[f] = el;
      el.setAttribute('data-k', K(obj));
      el.setAttribute('data-f', f);
      el.addEventListener('blur', function () { markTouched(obj, f); paintIssues(); });
    }
    function labelled(label, control, hint, wide) {
      return h('label', { class: 'dgx-f' + (wide ? ' wide' : '') }, h('span', { class: 'dgx-l' }, label), control, hint ? h('span', { class: 'dgx-h' }, hint) : null);
    }
    function textField(r, obj, f, label, o) {
      o = o || {};
      var input = h('input', {
        type: 'text', class: 'dgx-in' + (o.mono ? ' dgx-mono' : ''), value: str(obj[f]), placeholder: o.ph || '',
        autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false'
      });
      input.addEventListener('input', function () { obj[f] = input.value; touch(); });
      bindField(r, obj, f, input);
      return labelled(label, input, o.hint, o.wide);
    }
    function numberField(r, obj, f, label, o) {
      o = o || {};
      var v = toInt(obj[f]);
      var input = h('input', {
        type: 'number', class: 'dgx-in', value: v ? String(v) : '', placeholder: o.ph || '', inputmode: 'numeric',
        min: o.min, max: o.max, step: '1', autocomplete: 'off'
      });
      input.addEventListener('input', function () { obj[f] = input.value === '' ? 0 : Number(input.value); touch(); });
      bindField(r, obj, f, input);
      return labelled(label, input, o.hint, o.wide);
    }
    function secretField(r, obj, f, label, o) {
      o = o || {};
      var input = h('input', {
        type: 'password', class: 'dgx-in dgx-mono', value: str(obj[f]), placeholder: o.ph || '',
        autocomplete: 'new-password', autocapitalize: 'off', spellcheck: 'false'
      });
      input.addEventListener('input', function () { obj[f] = input.value; touch(); });
      bindField(r, obj, f, input);
      var shown = false;
      var eye = h('button', { type: 'button', class: 'dgx-ib', title: t('pw.show'), 'aria-label': t('pw.show'), 'aria-pressed': 'false' }, icon('eye'));
      eye.addEventListener('click', function () {
        shown = !shown;
        input.type = shown ? 'text' : 'password';
        eye.setAttribute('aria-pressed', String(shown));
        eye.title = shown ? t('pw.hide') : t('pw.show');
        eye.setAttribute('aria-label', eye.title);
        eye.textContent = '';
        eye.appendChild(icon(shown ? 'eyeoff' : 'eye'));
      });
      return labelled(label, h('div', { class: 'dgx-pw' }, input, eye), o.hint, o.wide);
    }
    function selectEl(options, value, onchange, attrs) {
      var sel = h('select', Object.assign({ class: 'dgx-sel' }, attrs || {}));
      var has = false;
      options.forEach(function (o) {
        if (o[0] === value) has = true;
        sel.appendChild(h('option', { value: o[0] }, o[1]));
      });
      if (!has && value !== '' && value !== undefined) sel.appendChild(h('option', { value: value }, value + t('missing')));
      sel.value = value;
      sel.addEventListener('change', function () { onchange(sel.value); });
      return sel;
    }
    function enumField(r, obj, f, label, options, onchange) {
      var sel = selectEl(options, obj[f], function (v) {
        markTouched(obj, f);
        obj[f] = v;
        if (onchange) onchange(v); else touch();
      });
      bindField(r, obj, f, sel);
      return labelled(label, sel);
    }
    function checkField(obj, f, label, onchange, state) {
      var input = h('input', { type: 'checkbox', role: 'switch', checked: state === undefined ? obj[f] === true : state });
      input.setAttribute('data-k', K(obj));
      input.setAttribute('data-f', f);
      input.addEventListener('change', function () { obj[f] = input.checked; if (onchange) onchange(); touch(); });
      return h('label', { class: 'dgx-chk' }, input, h('span', null, label));
    }
    /* 引用下拉:nodes/groups/内置 */
    function targetChoices(o) {
      var groups = [];
      if (o.nodes !== false) groups.push([t('tg.nodes'), S.draft.nodes.filter(function (n) { return trim(n.name) && trim(n.name) !== o.except; }).map(function (n) { return trim(n.name); })]);
      if (o.groups !== false) groups.push([t('tg.groups'), S.draft.groups.filter(function (g) { return trim(g.name) && trim(g.name) !== o.except; }).map(function (g) { return trim(g.name); })]);
      if (o.builtin) groups.push([t('tg.builtin'), ['DIRECT', 'REJECT']]);
      return groups;
    }
    function refSelect(value, choices, placeholder, onchange, attrs) {
      var sel = h('select', Object.assign({ class: 'dgx-sel' }, attrs || {}));
      var has = value === '';
      sel.appendChild(h('option', { value: '' }, placeholder));
      choices.forEach(function (g) {
        if (!g[1].length) return;
        var og = h('optgroup', { label: g[0] });
        g[1].forEach(function (n) { if (n === value) has = true; og.appendChild(h('option', { value: n }, n)); });
        sel.appendChild(og);
      });
      if (!has) sel.appendChild(h('option', { value: value }, value + t('missing')));
      sel.value = value;
      sel.addEventListener('change', function () { onchange(sel.value); });
      return sel;
    }

    /* ───────────── 引用重命名 / 删除 ───────────── */
    function proxyRefs(name) {
      var d = S.draft, out = { groups: 0, nodes: 0, rules: 0, fallback: 0 };
      d.groups.forEach(function (g) { if (g.proxies.some(function (p) { return trim(p) === name; })) out.groups++; });
      d.nodes.forEach(function (n) { if (n.type === 'socks5' && trim(n.dialerProxy) === name) out.nodes++; });
      d.rules.forEach(function (r) { if (trim(r.target) === name) out.rules++; });
      if (trim(d.fallback) === name) out.fallback = 1;
      return out;
    }
    function setRefs(name) {
      var n = 0;
      S.draft.rules.forEach(function (r) { if (r.type === 'RULE-SET' && trim(r.value) === name) n++; });
      return { rules: n };
    }
    function refTotal(o) { return (o.groups || 0) + (o.nodes || 0) + (o.rules || 0) + (o.fallback || 0); }
    function renameProxy(oldName, newName) {
      var d = S.draft, n = 0;
      d.groups.forEach(function (g) { g.proxies = g.proxies.map(function (p) { if (trim(p) === oldName) { n++; return newName; } return p; }); });
      d.nodes.forEach(function (x) { if (trim(x.dialerProxy) === oldName) { x.dialerProxy = newName; n++; } });
      d.rules.forEach(function (r) { if (trim(r.target) === oldName) { r.target = newName; n++; } });
      if (trim(d.fallback) === oldName) { d.fallback = newName; n++; }
      return n;
    }
    function renameSet(oldName, newName) {
      var n = 0;
      S.draft.rules.forEach(function (r) { if (r.type === 'RULE-SET' && trim(r.value) === oldName) { r.value = newName; n++; } });
      return n;
    }
    function clearProxyRefs(name) {
      var d = S.draft;
      d.groups.forEach(function (g) { g.proxies = g.proxies.filter(function (p) { return trim(p) !== name; }); });
      d.nodes.forEach(function (x) { if (trim(x.dialerProxy) === name) x.dialerProxy = ''; });
      d.rules.forEach(function (r) { if (trim(r.target) === name) r.target = ''; });
      if (trim(d.fallback) === name) d.fallback = 'DIRECT';
    }
    function clearSetRefs(name) {
      S.draft.rules.forEach(function (r) { if (r.type === 'RULE-SET' && trim(r.value) === name) r.value = ''; });
    }
    function takenProxyNames() {
      var tk = dict();
      S.draft.nodes.concat(S.draft.groups).forEach(function (x) { tk[trim(x.name)] = true; });
      return tk;
    }
    function takenSetNames() {
      var tk = dict();
      S.draft.ruleSets.forEach(function (x) { tk[trim(x.name)] = true; });
      return tk;
    }
    function uniqueName(base, taken) {
      for (var i = 1; i < 10000; i++) { var n = base + ' ' + i; if (!taken[n]) return n; }
      return base + ' ' + Date.now();
    }
    function copyName(name, taken) {
      var n = name + t('copy.suffix');
      if (!taken[n]) return n;
      for (var i = 2; i < 10000; i++) { var c = n + ' ' + i; if (!taken[c]) return c; }
      return n + ' ' + Date.now();
    }

    /* 名称输入:失焦/回车提交,级联更新引用 */
    function nameField(r, obj, kind) {
      var input = h('input', {
        type: 'text', class: 'dgx-in', value: str(obj.name), placeholder: kind === 'set' ? t('f.setNamePh') : t('f.namePh'),
        autocomplete: 'off', spellcheck: 'false'
      });
      bindField(r, obj, 'name', input);
      function commit() {
        var oldName = trim(obj.name), v = trim(input.value);
        if (v === oldName) { input.value = obj.name = v; return; }
        var e = nameError(v, t);
        if (!e) {
          var taken = kind === 'set' ? takenSetNames() : takenProxyNames();
          if (taken[v]) e = t('v.name.used', { n: v });
        }
        if (e) { toast(e, 'error'); input.value = obj.name; markTouched(obj, 'name'); paintIssues(); return; }
        var n = 0;
        if (oldName) n = kind === 'set' ? renameSet(oldName, v) : renameProxy(oldName, v);
        obj.name = v;
        input.value = v;
        if (n) toast(t('refs.updated', { n: n }), 'success');
        touch();
        setTimeout(function () { if (alive) renderPanel(true); }, 0);
      }
      input.addEventListener('change', commit);
      input.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); commit(); } });
      return labelled(t('f.name'), input);
    }

    /* 删除确认(label 是词典键:node / group / set / rule) */
    async function removeItem(kind, list, obj, label) {
      var name = trim(obj.name), refs = null, msg = '';
      var lb = t('lb.' + label);
      if (kind === 'proxy' && name) refs = proxyRefs(name);
      if (kind === 'set' && name) refs = setRefs(name);
      if (refs && refTotal(refs) > 0) {
        msg = t('rm.confirmRefs', { name: name, list: kind === 'set' ? t('refs.setRules', { n: refs.rules }) : t('refs.list', refs) });
        if (!(await confirmAsk(msg))) return;
      } else if (kind === 'rule') {
        /* 规则:无需确认 */
      } else if (!(await confirmAsk(name ? t('rm.confirm', { label: lb, name: name }) : t('rm.confirmNoName', { label: lb })))) {
        return;
      }
      if (!alive) return;
      var i = list.indexOf(obj);
      if (i < 0) return;
      list.splice(i, 1);
      if (kind === 'proxy' && name) clearProxyRefs(name);
      if (kind === 'set' && name) clearSetRefs(name);
      touch();
      renderPanel(true);
      say(t('rm.done', { label: lb }));
    }
    function moveItem(list, obj, delta, dir) {
      var i = list.indexOf(obj), j = i + delta;
      if (i < 0 || j < 0 || j >= list.length) return;
      list.splice(i, 1);
      list.splice(j, 0, obj);
      focusReq = { k: K(obj), a: dir };
      touch();
      renderPanel(true);
      say(t('moved', { n: j + 1, total: list.length }));
    }
    function dupItem(list, obj, mk) {
      var c = mk(clone(obj));
      list.splice(list.indexOf(obj) + 1, 0, c);
      EXP.add(c);
      focusReq = { k: K(c), f: 'name' };
      touch();
      renderPanel(true);
    }

    /* ───────────── 面板渲染 ───────────── */
    function renderPanel(keepFocus) {
      var snap = keepFocus === true ? snapFocus() : null;
      var hgt = panelEl.offsetHeight;
      if (hgt) panelEl.style.minHeight = hgt + 'px';
      REG.length = 0;
      panelEl.textContent = '';
      if (S.loading) {
        panelEl.appendChild(h('div', { class: 'dgx-load' }, h('span', { class: 'dgx-spin' }), t('ld.config')));
      } else if (S.loadError) {
        panelEl.appendChild(h('div', { class: 'dgx-pane' },
          h('div', { class: 'dgx-note err', role: 'alert' }, t('ld.failed', { msg: S.loadError })),
          h('button', { type: 'button', class: 'dgx-btn', onclick: load }, t('ld.reload'))));
      } else {
        var builder = { nodes: nodesPanel, groups: groupsPanel, sets: setsPanel, rules: rulesPanel, publish: publishPanel }[S.tab];
        panelEl.appendChild(builder());
      }
      paintIssues();
      panelEl.style.minHeight = '';
      applyFocus(snap);
      syncPoll();
    }
    function snapFocus() {
      var a = document.activeElement;
      if (!a || !root.contains(a)) return null;
      var o = {
        k: a.getAttribute('data-k'), f: a.getAttribute('data-f'), a: a.getAttribute('data-a'),
        t: a.getAttribute('data-t'), id: a.id
      };
      try { o.s = a.selectionStart; o.e = a.selectionEnd; } catch (e) { /* ignore */ }
      return o.k || o.t || o.id ? o : null;
    }
    function find(o) {
      var sel = null;
      if (o.k && o.f) sel = '[data-k="' + o.k + '"][data-f="' + o.f + '"]';
      else if (o.k && o.a) sel = '[data-k="' + o.k + '"][data-a="' + o.a + '"]';
      else if (o.id) sel = '#' + o.id;
      return sel ? panelEl.querySelector(sel) : null;
    }
    function applyFocus(snap) {
      var req = focusReq; focusReq = null;
      var target = null;
      if (req) {
        target = find(req);
        if (!target || target.disabled) {
          if (req.a === 'up') target = find({ k: req.k, a: 'down' });
          else if (req.a === 'down') target = find({ k: req.k, a: 'up' });
        }
        if (target && target.scrollIntoView) { try { target.scrollIntoView({ block: 'nearest' }); } catch (e) { /* ignore */ } }
      } else if (snap) {
        target = find(snap);
      }
      if (target && !target.disabled) {
        target.focus();
        if (snap && snap.s !== undefined && snap.s !== null && !req) { try { target.setSelectionRange(snap.s, snap.e); } catch (e) { /* ignore */ } }
      }
    }

    function listBar(buttons, extra) {
      return h('div', { class: 'dgx-bar' }, buttons, h('span', { class: 'sp' }), extra);
    }
    function emptyState(text) { return h('div', { class: 'dgx-empty' }, text); }

    /* 通用行骨架:头部 + 可展开主体 */
    function cardRow(list, obj, o) {
      var li = h('li', { class: 'dgx-card', 'data-k': K(obj) });
      var r = reg(obj);
      var open = EXP.has(obj);
      var nameEl = h('span', { class: 'dgx-nm' });
      var subEl = h('span', { class: 'dgx-sub' });
      var dot = h('span', { class: 'dgx-bad', hidden: true, title: t('issues.dot') });
      r.dot = dot;
      var body = h('div', { class: 'dgx-rb', hidden: !open });
      var toggle = h('button', {
        type: 'button', class: 'dgx-rt', 'aria-expanded': open ? 'true' : 'false', 'data-k': K(obj), 'data-a': 'toggle',
        onclick: function () {
          var ex = toggle.getAttribute('aria-expanded') !== 'true';
          toggle.setAttribute('aria-expanded', String(ex));
          body.hidden = !ex;
          if (ex) EXP.add(obj); else EXP.delete(obj);
        }
      }, h('span', { class: 'dgx-chevw' }, (function () { var s = icon('chev'); s.setAttribute('class', 'dgx-chev'); return s; })()),
      nameEl, o.chips(obj), subEl, dot);
      r.refresh = function () {
        var nm = trim(obj.name);
        nameEl.textContent = nm || t('unnamed');
        nameEl.className = 'dgx-nm' + (nm ? '' : ' empty');
        subEl.textContent = o.sub(obj);
      };
      var i = list.indexOf(obj);
      var acts = h('div', { class: 'dgx-ra' },
        ibtn('up', t('act.up'), function () { moveItem(list, obj, -1, 'up'); }, { disabled: i === 0, 'data-k': K(obj), 'data-a': 'up' }),
        ibtn('down', t('act.down'), function () { moveItem(list, obj, 1, 'down'); }, { disabled: i === list.length - 1, 'data-k': K(obj), 'data-a': 'down' }),
        ibtn('copy', t('act.copy'), function () { dupItem(list, obj, o.dup); }),
        ibtn('trash', t('act.del'), function () { removeItem(o.kind, list, obj, o.label); }, { cls: 'del' }));
      li.appendChild(h('div', { class: 'dgx-rh' }, toggle, acts));
      var msgs = h('ul', { class: 'dgx-msgs dgx-rowmsgs', 'aria-live': 'polite' });
      r.msgEl = msgs;
      li.appendChild(body);
      li.appendChild(msgs);
      o.fill(body, r, obj);
      r.refresh();
      return li;
    }

    /* ── 节点 ── */
    function newNode(type) {
      var tls = type !== 'socks5';
      var n = { name: uniqueName(t('def.node'), takenProxyNames()), type: type, server: '', port: tls ? 443 : 1080 };
      if (tls) { n.password = ''; n.udp = true; } else { n.udp = false; }
      return n;
    }
    function addNode(type) {
      var n = newNode(type);
      S.draft.nodes.push(n);
      EXP.add(n);
      focusReq = { k: K(n), f: 'server' };
      touch();
      renderPanel();
    }
    function nodeFill(body, r, n) {
      var tls = n.type === 'anytls' || n.type === 'hysteria2';
      var grid = h('div', { class: 'dgx-grid' });
      grid.appendChild(nameField(r, n, 'proxy'));
      grid.appendChild(enumField(r, n, 'type', t('f.type'), opts(NODE_TYPES, 'nt.'), function (v) {
        var isTls = v === 'anytls' || v === 'hysteria2';
        if (!isTls) { delete n.sni; delete n.skipCertVerify; if (n.port === 443) n.port = 1080; }
        else { delete n.username; delete n.dialerProxy; if (n.port === 1080) n.port = 443; if (n.udp === undefined) n.udp = true; }
        touch(); renderPanel(true);
      }));
      grid.appendChild(textField(r, n, 'server', t('f.server'), { ph: 'example.com', mono: true }));
      grid.appendChild(numberField(r, n, 'port', t('f.port'), { min: 1, max: 65535, ph: '443' }));
      if (n.type === 'socks5') {
        grid.appendChild(textField(r, n, 'username', t('f.username.opt'), { mono: true }));
        grid.appendChild(secretField(r, n, 'password', t('f.password.opt')));
        var dsel = refSelect(trim(n.dialerProxy), targetChoices({ except: trim(n.name) }), t('f.none'), function (v) { n.dialerProxy = v; markTouched(n, 'dialerProxy'); touch(); renderPanel(true); });
        bindField(r, n, 'dialerProxy', dsel);
        grid.appendChild(labelled(t('f.dialer'), dsel));
      } else {
        grid.appendChild(secretField(r, n, 'password', t('f.password')));
        grid.appendChild(textField(r, n, 'sni', t('f.sni'), { ph: t('f.sniPh'), mono: true }));
      }
      var flags = h('div', { class: 'wide', style: 'display:flex;gap:24px;flex-wrap:wrap' });
      flags.appendChild(checkField(n, 'udp', t('f.udp')));
      if (tls) flags.appendChild(checkField(n, 'skipCertVerify', t('f.skipCert')));
      grid.appendChild(flags);
      body.appendChild(grid);
    }
    function nodesPanel() {
      var d = S.draft;
      var wrap = h('div');
      wrap.appendChild(listBar(NODE_TYPES.map(function (ty) {
        var label = t('nt.' + ty);
        return h('button', { type: 'button', class: 'dgx-btn sm blue', title: t('nodes.add', { type: label }), onclick: function () { addNode(ty); } }, icon('plus'), label);
      })));
      if (!d.nodes.length) { wrap.appendChild(emptyState(t('nodes.empty'))); return wrap; }
      var ul = h('ul', { class: 'dgx-list' });
      d.nodes.forEach(function (n) {
        ul.appendChild(cardRow(d.nodes, n, {
          kind: 'proxy', label: 'node',
          chips: function (o) { return h('span', { class: 'dgx-chip' }, optLabel(t, NODE_TYPES, 'nt.', o.type)); },
          sub: function (o) {
            var s = trim(o.server) ? trim(o.server) + (toInt(o.port) ? ':' + toInt(o.port) : '') : '';
            if (o.type === 'socks5' && trim(o.dialerProxy)) s += (s ? '  ·  ' : '') + t('via', { n: trim(o.dialerProxy) });
            return s;
          },
          dup: function (c) { c.name = copyName(trim(c.name) || t('def.node'), takenProxyNames()); return c; },
          fill: nodeFill
        }));
      });
      wrap.appendChild(ul);
      return wrap;
    }

    /* ── 代理组 ── */
    function addGroup() {
      var g = { name: uniqueName(t('def.group'), takenProxyNames()), type: 'fallback', proxies: [], url: DEFAULT_PROBE, interval: 300 };
      S.draft.groups.push(g);
      EXP.add(g);
      focusReq = { k: K(g), f: 'name' };
      touch();
      renderPanel();
    }
    function groupFill(body, r, g) {
      var grid = h('div', { class: 'dgx-grid' });
      grid.appendChild(nameField(r, g, 'proxy'));
      grid.appendChild(enumField(r, g, 'type', t('f.type'), opts(GROUP_TYPES, 'gt.')));
      grid.appendChild(textField(r, g, 'url', t('g.url'), { mono: true, ph: DEFAULT_PROBE }));
      grid.appendChild(numberField(r, g, 'interval', t('g.interval'), { min: 1, max: 86400, ph: '300' }));
      body.appendChild(grid);
      var box = h('div', { style: 'margin-top:14px' });
      box.appendChild(h('div', { class: 'dgx-l', style: 'margin-bottom:6px' }, g.type === 'fallback' ? t('g.membersOrder') : t('g.members')));
      var exists = dict();
      S.draft.nodes.concat(S.draft.groups).forEach(function (x) { exists[trim(x.name)] = true; });
      var ul = h('ul', { class: 'dgx-mem' });
      g.proxies.forEach(function (m, i) {
        var miss = !exists[trim(m)] || trim(m) === trim(g.name);
        ul.appendChild(h('li', null,
          h('span', { class: 'n' }, String(i + 1)),
          h('span', { class: 'v' + (miss ? ' miss' : ''), title: m }, m),
          ibtn('up', t('g.memberUp'), function () { memberMove(g, i, -1); }, { disabled: i === 0, 'data-k': K(g), 'data-a': 'mu' + i }),
          ibtn('down', t('g.memberDown'), function () { memberMove(g, i, 1); }, { disabled: i === g.proxies.length - 1, 'data-k': K(g), 'data-a': 'md' + i }),
          ibtn('x', t('g.memberRemove'), function () { g.proxies.splice(i, 1); touch(); focusReq = { k: K(g), f: 'proxies' }; renderPanel(true); }, { cls: 'del' })));
      });
      if (g.proxies.length) box.appendChild(ul);
      var inGroup = dict();
      g.proxies.forEach(function (m) { inGroup[trim(m)] = true; });
      var choices = targetChoices({ except: trim(g.name) }).map(function (c) { return [c[0], c[1].filter(function (n) { return !inGroup[n]; })]; });
      var addSel = refSelect('', choices, t('g.addMember'), function (v) {
        if (!v) return;
        g.proxies.push(v);
        markTouched(g, 'proxies');
        touch();
        focusReq = { k: K(g), f: 'proxies' };
        renderPanel(true);
      }, { 'aria-label': t('g.addMemberAria'), 'data-k': K(g), 'data-f': 'proxies', style: 'max-width:260px' });
      r.fields.proxies = addSel;
      addSel.addEventListener('blur', function () { markTouched(g, 'proxies'); paintIssues(); });
      box.appendChild(addSel);
      body.appendChild(box);
    }
    function memberMove(g, i, delta) {
      var j = i + delta;
      if (j < 0 || j >= g.proxies.length) return;
      var tmp = g.proxies.splice(i, 1)[0];
      g.proxies.splice(j, 0, tmp);
      focusReq = { k: K(g), a: (delta < 0 ? 'mu' : 'md') + j };
      touch();
      renderPanel(true);
    }
    function groupsPanel() {
      var d = S.draft, wrap = h('div');
      wrap.appendChild(listBar(h('button', { type: 'button', class: 'dgx-btn sm blue', onclick: addGroup }, icon('plus'), t('groups.add'))));
      if (!d.groups.length) { wrap.appendChild(emptyState(t('groups.empty'))); return wrap; }
      var ul = h('ul', { class: 'dgx-list' });
      d.groups.forEach(function (g) {
        ul.appendChild(cardRow(d.groups, g, {
          kind: 'proxy', label: 'group',
          chips: function (o) { return h('span', { class: 'dgx-chip o' }, optLabel(t, GROUP_TYPES, 'gt.', o.type)); },
          sub: function (o) { return t('g.sub', { n: o.proxies.length }); },
          dup: function (c) { c.name = copyName(trim(c.name) || t('def.group'), takenProxyNames()); return c; },
          fill: groupFill
        }));
      });
      wrap.appendChild(ul);
      return wrap;
    }

    /* ── 规则组 ── */
    function addSet() {
      var s = { name: uniqueName(t('def.set'), takenSetNames()), behavior: 'domain', type: 'inline', payload: [] };
      S.draft.ruleSets.push(s);
      EXP.add(s);
      focusReq = { k: K(s), f: 'name' };
      touch();
      renderPanel();
    }
    function urlHint(fmt) { return fmt === 'mrs' ? 'https://example.com/rules.mrs' : 'https://example.com/rules.yaml'; }
    function setFill(body, r, s) {
      var grid = h('div', { class: 'dgx-grid' });
      grid.appendChild(nameField(r, s, 'set'));
      grid.appendChild(enumField(r, s, 'behavior', t('s.behavior'), opts(BEHAVIORS, 'bh.'), function () {
        /* 联动:MRS 不支持经典,切到经典时格式退回 YAML */
        if (s.type === 'http' && s.format === 'mrs' && !MRS_BEHAVIORS[s.behavior]) {
          s.format = 'yaml';
          toast(t('s.mrsReset'), 'error');
          touch(); renderPanel(true);
          return;
        }
        touch();
      }));
      grid.appendChild(enumField(r, s, 'type', t('s.source'), opts(SET_TYPES, 'st.'), function (v) {
        if (v === 'http') { delete s.payload; s.url = s.url || ''; s.interval = s.interval || 86400; s.format = s.format || 'yaml'; }
        else { delete s.url; delete s.interval; delete s.format; s.payload = []; }
        touch(); renderPanel(true);
      }));
      if (s.type === 'http') {
        var urlField = textField(r, s, 'url', t('s.url'), { mono: true, ph: urlHint(s.format), wide: true });
        grid.appendChild(urlField);
        grid.appendChild(numberField(r, s, 'interval', t('s.interval'), { min: 1, ph: '86400' }));
        var prevFormat = s.format;
        grid.appendChild(enumField(r, s, 'format', t('s.format'), opts(FORMATS, 'fm.'), function (v) {
          if (v === 'mrs' && !MRS_BEHAVIORS[s.behavior]) {
            /* 非法组合:退回原格式,下拉需重绘才能复位 */
            s.format = prevFormat;
            toast(t('s.mrsReject'), 'error');
            touch(); renderPanel(true);
            return;
          }
          prevFormat = v;
          urlField.querySelector('input').placeholder = urlHint(v);
          touch();
        }));
      } else {
        var ta = h('textarea', {
          class: 'dgx-ta dgx-mono', rows: '6', spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off',
          placeholder: s.behavior === 'domain' ? '+.example.com\nwww.example.org' : s.behavior === 'ipcidr' ? '10.0.0.0/8\nfd00::/8' : 'DOMAIN-SUFFIX,example.com\nIP-CIDR,10.0.0.0/8,no-resolve'
        });
        ta.value = arr(s.payload).join('\n');
        var count = h('span', { class: 'dgx-h' });
        function recount() { count.textContent = t('s.count', { n: arr(s.payload).length }); }
        ta.addEventListener('input', function () {
          s.payload = ta.value.split('\n').map(trim).filter(Boolean);
          recount();
          touch();
        });
        bindField(r, s, 'payload', ta);
        recount();
        grid.appendChild(labelled(t('s.payload'), ta, null, true));
        grid.lastChild.appendChild(count);
      }
      body.appendChild(grid);
    }
    function setsPanel() {
      var d = S.draft, wrap = h('div');
      wrap.appendChild(listBar(h('button', { type: 'button', class: 'dgx-btn sm blue', onclick: addSet }, icon('plus'), t('sets.add'))));
      if (!d.ruleSets.length) { wrap.appendChild(emptyState(t('sets.empty'))); return wrap; }
      var ul = h('ul', { class: 'dgx-list' });
      d.ruleSets.forEach(function (s) {
        ul.appendChild(cardRow(d.ruleSets, s, {
          kind: 'set', label: 'set',
          chips: function (o) {
            return [h('span', { class: 'dgx-chip' }, optLabel(t, BEHAVIORS, 'bh.', o.behavior)), h('span', { class: 'dgx-chip g' }, o.type === 'http' ? t('st.http') : t('st.inline'))];
          },
          sub: function (o) {
            var used = setRefs(trim(o.name)).rules;
            var base = o.type === 'http' ? trim(o.url) : t('s.sub.count', { n: arr(o.payload).length });
            return base + (used ? '  ·  ' + t('s.sub.used', { n: used }) : '');
          },
          dup: function (c) { c.name = copyName(trim(c.name) || t('def.set'), takenSetNames()); return c; },
          fill: setFill
        }));
      });
      wrap.appendChild(ul);
      return wrap;
    }

    /* ── 规则 ── */
    function addRule() {
      var d = S.draft;
      var tg = d.groups.length ? trim(d.groups[0].name) : d.nodes.length ? trim(d.nodes[0].name) : 'DIRECT';
      var r = { type: 'DOMAIN-SUFFIX', value: '', target: tg };
      d.rules.push(r);
      S.ruleFilter = '';
      focusReq = { k: K(r), f: 'value' };
      touch();
      renderPanel();
    }
    function ruleMatches(r, q) {
      return !q || [r.type, r.value, r.target].some(function (x) { return str(x).toLowerCase().indexOf(q) >= 0; });
    }
    var dragRule = null;
    function ruleRow(r, i, total, filtered) {
      var d = S.draft, reg1 = reg(r);
      var li = h('li', { class: 'dgx-card', 'data-k': K(r) });
      var line = h('div', { class: 'dgx-rule' });
      var grip = h('button', {
        type: 'button', class: 'dgx-ib dgx-grip', title: t('r.gripTitle'), 'aria-label': t('r.grip', { i: i + 1 }),
        disabled: filtered, 'data-k': K(r), 'data-a': 'grip'
      }, icon('grip'));
      grip.classList.add('g');
      grip.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowUp') { e.preventDefault(); moveItem(d.rules, r, -1, 'grip'); }
        else if (e.key === 'ArrowDown') { e.preventDefault(); moveItem(d.rules, r, 1, 'grip'); }
      });
      grip.addEventListener('mousedown', function () { if (!filtered) line.draggable = true; });
      line.addEventListener('dragstart', function (e) {
        if (!line.draggable) { e.preventDefault(); return; }
        dragRule = r;
        line.classList.add('dragging');
        try { e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', String(i)); } catch (x) { /* ignore */ }
      });
      line.addEventListener('dragend', function () {
        dragRule = null; line.draggable = false; line.classList.remove('dragging');
        Array.prototype.forEach.call(panelEl.querySelectorAll('.drop-a,.drop-b'), function (n) { n.classList.remove('drop-a', 'drop-b'); });
      });
      line.addEventListener('dragover', function (e) {
        if (!dragRule || dragRule === r) return;
        e.preventDefault();
        var rect = line.getBoundingClientRect(), before = e.clientY < rect.top + rect.height / 2;
        line.classList.toggle('drop-a', before);
        line.classList.toggle('drop-b', !before);
      });
      line.addEventListener('dragleave', function () { line.classList.remove('drop-a', 'drop-b'); });
      line.addEventListener('drop', function (e) {
        if (!dragRule || dragRule === r) return;
        e.preventDefault();
        var rect = line.getBoundingClientRect(), before = e.clientY < rect.top + rect.height / 2;
        var from = d.rules.indexOf(dragRule);
        var item = d.rules.splice(from, 1)[0];
        var to = d.rules.indexOf(r) + (before ? 0 : 1);
        d.rules.splice(to, 0, item);
        focusReq = { k: K(item), a: 'grip' };
        dragRule = null;
        touch();
        renderPanel(true);
        say(t('moved', { n: to + 1, total: d.rules.length }));
      });

      var typeSel = selectEl(RULE_TYPES.map(function (ty) { return [ty, t('rt.' + ty) + ' · ' + ty]; }), r.type, function (v) {
        markTouched(r, 'type');
        var wasSet = r.type === 'RULE-SET';
        r.type = v;
        if ((v === 'RULE-SET') !== wasSet) r.value = '';
        if (!NO_RESOLVE_TYPES[v]) delete r.noResolve;
        touch(); renderPanel(true);
      }, { 'aria-label': t('r.type', { i: i + 1 }) });
      bindField(reg1, r, 'type', typeSel);
      typeSel.classList.add('t');
      var valEl;
      if (r.type === 'RULE-SET') {
        valEl = refSelect(trim(r.value), [[t('tg.sets'), d.ruleSets.filter(function (s) { return trim(s.name); }).map(function (s) { return trim(s.name); })]], t('r.pickSet'), function (v) {
          r.value = v; markTouched(r, 'value'); touch();
        }, { 'aria-label': t('r.set', { i: i + 1 }) });
      } else {
        valEl = h('input', {
          type: 'text', class: 'dgx-in dgx-mono', value: str(r.value), placeholder: VALUE_PLACEHOLDER[r.type] || '',
          autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'aria-label': t('r.value', { i: i + 1 })
        });
        valEl.addEventListener('input', function () { r.value = valEl.value; touch(); });
      }
      bindField(reg1, r, 'value', valEl);
      valEl.classList.add('v');
      var tgtEl = refSelect(trim(r.target), targetChoices({ builtin: true }), t('r.pickTarget'), function (v) {
        r.target = v; markTouched(r, 'target'); touch();
      }, { 'aria-label': t('r.target', { i: i + 1 }) });
      bindField(reg1, r, 'target', tgtEl);
      tgtEl.classList.add('w');
      var nr = h('span', { class: 'n' });
      if (NO_RESOLVE_TYPES[r.type]) {
        var cb = h('input', { type: 'checkbox', checked: r.noResolve === true });
        cb.addEventListener('change', function () { if (cb.checked) r.noResolve = true; else delete r.noResolve; touch(); });
        nr = h('label', { class: 'dgx-nr n', title: t('r.noResolve') }, cb, 'no-resolve');
      }
      var acts = h('div', { class: 'dgx-ra a' },
        ibtn('up', t('act.up'), function () { moveItem(d.rules, r, -1, 'up'); }, { disabled: filtered || i === 0, 'data-k': K(r), 'data-a': 'up' }),
        ibtn('down', t('act.down'), function () { moveItem(d.rules, r, 1, 'down'); }, { disabled: filtered || i === total - 1, 'data-k': K(r), 'data-a': 'down' }),
        ibtn('copy', t('act.copy'), function () { dupItem(d.rules, r, function (c) { return c; }); }),
        ibtn('trash', t('act.del'), function () { removeItem('rule', d.rules, r, 'rule'); }, { cls: 'del' }));
      line.appendChild(grip);
      line.appendChild(h('span', { class: 'dgx-idx i' }, String(i + 1)));
      line.appendChild(typeSel);
      line.appendChild(valEl);
      line.appendChild(tgtEl);
      line.appendChild(nr);
      line.appendChild(acts);
      var msgs = h('ul', { class: 'dgx-msgs dgx-rowmsgs', 'aria-live': 'polite' });
      reg1.msgEl = msgs;
      li.appendChild(line);
      li.appendChild(msgs);
      return li;
    }
    function rulesPanel() {
      var d = S.draft, wrap = h('div');
      var q = S.ruleFilter.trim().toLowerCase();
      var filter = h('input', {
        type: 'search', class: 'dgx-in dgx-search', placeholder: t('rules.filter'), value: S.ruleFilter, 'aria-label': t('rules.filter'),
        'data-t': 'filter', id: 'dgx-rule-filter', autocomplete: 'off'
      });
      filter.addEventListener('input', function () { S.ruleFilter = filter.value; renderPanel(true); });
      wrap.appendChild(listBar(
        h('button', { type: 'button', class: 'dgx-btn sm blue', onclick: addRule }, icon('plus'), t('rules.add')),
        d.rules.length ? filter : null));
      if (!d.rules.length) wrap.appendChild(emptyState(t('rules.empty')));
      var ul = h('ul', { class: 'dgx-list' });
      var shown = 0;
      d.rules.forEach(function (r, i) {
        if (!ruleMatches(r, q)) return;
        shown++;
        ul.appendChild(ruleRow(r, i, d.rules.length, !!q));
      });
      if (d.rules.length) {
        if (q && !shown) wrap.appendChild(emptyState(t('rules.noMatch')));
        else wrap.appendChild(ul);
      }
      /* 兜底 MATCH 与 IPv6 */
      wrap.appendChild(h('div', { class: 'dgx-sec' }, t('rules.fallback')));
      var fb = h('div', { class: 'dgx-card' });
      var fr = reg(d);
      var fsel = refSelect(trim(d.fallback), targetChoices({ builtin: true }), t('r.pickTarget'), function (v) {
        d.fallback = v; markTouched(d, 'fallback'); touch();
      }, { 'aria-label': t('rules.fallbackAria') });
      bindField(fr, d, 'fallback', fsel);
      fr.msgEl = h('ul', { class: 'dgx-msgs dgx-rowmsgs', 'aria-live': 'polite' });
      fb.appendChild(h('div', { class: 'dgx-rule fix' },
        h('span', { class: 'g' }), h('span', { class: 'dgx-idx i' }, '∞'),
        h('span', { class: 'dgx-chip t', style: 'justify-self:start' }, 'MATCH'),
        h('span', { class: 'dgx-sub v' }, t('rules.restTraffic')), fsel, h('span', { class: 'n' }), h('span', { class: 'a' })));
      fsel.classList.add('w');
      fb.appendChild(fr.msgEl);
      wrap.appendChild(fb);
      var v6 = h('div', { class: 'dgx-card' }, h('div', { class: 'dgx-rule-extra' }, checkField(d, 'ipv6', 'IPv6')));
      v6.style.marginTop = '8px';
      wrap.appendChild(v6);
      return wrap;
    }

    /* ───────────── 发布 ───────────── */
    function loadUsers() {
      if (Array.isArray(ctx.users) && ctx.users.length) { S.users = ctx.users; return Promise.resolve(); }
      if (S.users && S.users.length) return Promise.resolve();
      return api('GET', '/users').then(function (r) {
        if (!alive) return;
        S.users = arr(r && r.users); S.usersError = '';
      }, function (e) { if (alive) { S.users = []; S.usersError = errMsg(e); } });
    }
    function publishPanel() {
      var wrap = h('div');
      var users = (Array.isArray(ctx.users) && ctx.users.length ? ctx.users : S.users);
      if (!users && !S.usersError) {
        loadUsers().then(function () { if (alive && S.tab === 'publish') renderPanel(true); });
        wrap.appendChild(h('div', { class: 'dgx-load' }, h('span', { class: 'dgx-spin' }), t('pub.usersLoading')));
        return wrap;
      }
      users = arr(users).slice().sort(function (a, b) { return str(a.email).localeCompare(str(b.email)); });
      var savedV = validate(S.saved, t);
      var dirty = isDirty();
      var pane = h('div', { class: 'dgx-pane' });
      pane.appendChild(h('div', { class: 'dgx-ph' },
        h('h3', null, t('pub.title')),
        h('span', { class: 'dgx-chip' }, savedLabel()),
        h('span', { class: 'dgx-sub' }),
        h('button', { type: 'button', class: 'dgx-btn sm', disabled: S.version === 0, onclick: function () { openPreview('saved'); } }, t('pub.previewSaved'))));
      if (S.version === 0) pane.appendChild(h('div', { class: 'dgx-note warn', role: 'status' }, t('pub.noSaved')));
      else if (dirty) pane.appendChild(h('div', { class: 'dgx-note warn', role: 'status' }, t('pub.dirty', { v: S.version })));
      if (S.version > 0 && savedV.list.length) {
        pane.appendChild(h('div', { class: 'dgx-note warn', role: 'alert' }, t('pub.savedIssues', { n: savedV.list.length, msg: savedV.list[0].msg })));
      }
      if (S.publishError) pane.appendChild(h('div', { class: 'dgx-note err', role: 'alert' }, S.publishError));
      if (S.lastPublish) pane.appendChild(h('div', { class: 'dgx-note ok', role: 'status' }, t('pub.done', { v: S.lastPublish.version, n: S.lastPublish.count })));
      if (S.usersError) pane.appendChild(h('div', { class: 'dgx-note err', role: 'alert' }, t('pub.usersFailed', { msg: S.usersError })));

      var q = S.userQuery.trim().toLowerCase();
      var visible = users.filter(function (u) { return !q || str(u.email).toLowerCase().indexOf(q) >= 0; });
      var emails = dict();
      users.forEach(function (u) { emails[u.email] = true; });
      S.sel.forEach(function (e) { if (!emails[e]) S.sel.delete(e); });

      var search = h('input', { type: 'search', class: 'dgx-in dgx-search', placeholder: t('pub.search'), value: S.userQuery, 'aria-label': t('pub.search'), id: 'dgx-user-q', autocomplete: 'off' });
      var allBox = h('input', { type: 'checkbox', 'aria-label': t('pub.allAria'), id: 'dgx-user-all' });
      var count = h('span', { class: 'dgx-sub', 'aria-live': 'polite' });
      var pubBtn = h('button', { type: 'button', class: 'dgx-btn pri', onclick: publish }, t('pub.btn'));
      function sync() {
        var n = S.sel.size;
        var sel = visible.filter(function (u) { return S.sel.has(u.email); }).length;
        allBox.checked = visible.length > 0 && sel === visible.length;
        allBox.indeterminate = sel > 0 && sel < visible.length;
        allBox.disabled = !visible.length;
        count.textContent = t('pub.selected', { n: n, total: users.length });
        pubBtn.disabled = S.publishing || !n || S.version === 0;
        pubBtn.textContent = S.publishing ? t('pub.btnBusy') : n ? t('pub.btnN', { n: n }) : t('pub.btn');
      }
      search.addEventListener('input', function () { S.userQuery = search.value; renderPanel(true); });
      allBox.addEventListener('change', function () {
        visible.forEach(function (u) { if (allBox.checked) S.sel.add(u.email); else S.sel.delete(u.email); });
        Array.prototype.forEach.call(wrap.querySelectorAll('.dgx-users input'), function (i) { i.checked = allBox.checked; });
        sync();
      });
      pane.appendChild(h('div', { class: 'dgx-bar' },
        h('label', { class: 'dgx-nr' }, allBox, t('pub.all')), search, h('span', { class: 'sp' }), count));
      if (!users.length) {
        pane.appendChild(emptyState(t('pub.noUsers')));
      } else if (!visible.length) {
        pane.appendChild(emptyState(t('pub.noMatch')));
      } else {
        var ul = h('ul', { class: 'dgx-users' });
        visible.forEach(function (u) {
          var cb = h('input', { type: 'checkbox', checked: S.sel.has(u.email) });
          cb.addEventListener('change', function () { if (cb.checked) S.sel.add(u.email); else S.sel.delete(u.email); sync(); });
          ul.appendChild(h('li', { class: u.disabled ? 'off' : '' }, h('label', null,
            cb, h('span', { class: 'e', title: u.email }, u.email),
            u.disabled ? h('span', { class: 'dgx-chip g' }, t('pub.disabled')) : null,
            typeof u.revision === 'number' ? h('span', { class: 'r' }, t('pub.revision', { n: u.revision })) : null)));
        });
        pane.appendChild(ul);
      }
      pane.appendChild(h('div', { class: 'dgx-foot' }, h('span', { class: 'sp' }), pubBtn));
      wrap.appendChild(pane);
      depHost = null;
      if (S.deploy) { depHost = h('div', { class: 'dgx-pane dgx-dep' }); wrap.appendChild(depHost); paintDeploy(); }
      sync();
      return wrap;
    }
    /* ───────────── 部署进度 ─────────────
     * 只记录「本次发布」的目标用户(及服务器返回的目标修订),状态完全来自 GET /live?watch=0;
     * 没有的数据就显示为未知,不推断。仅当发布页可见时轮询,切走/隐藏/登出即停止,过期响应一律丢弃。 */
    var POLL_MS = 3000;
    function isNum(v) { return typeof v === 'number' && isFinite(v); }
    function startDeploy(version, emails, r) {
      var got = dict();
      arr(r && r.targets).forEach(function (x) {
        if (x && typeof x.email === 'string' && isNum(x.revision) && x.revision >= 0) got[x.email.toLowerCase()] = Math.floor(x.revision);
      });
      var targets = emails.map(function (e) {
        var rev = got[e.toLowerCase()];
        return { email: e, revision: rev === undefined ? null : rev };
      }).sort(function (a, b) { return a.email.localeCompare(b.email); });
      stopPoll();
      S.deploy = { id: ++POLL.seq, version: version, targets: targets, devices: null, at: 0, error: null, unsupported: false };
    }
    /* 只保留需要的字段并校验类型;丢弃连接明细(flows) */
    function cleanDevices(r) {
      if (!r || !Array.isArray(r.devices)) return null;
      return r.devices.filter(function (d) { return d && typeof d.email === 'string'; }).map(function (d) {
        return {
          email: d.email, deviceId: typeof d.deviceId === 'string' ? d.deviceId : '',
          online: typeof d.online === 'boolean' ? d.online : null,
          lastSeenAt: isNum(d.lastSeenAt) && d.lastSeenAt > 0 ? (d.lastSeenAt < 1e11 ? d.lastSeenAt * 1000 : d.lastSeenAt) : 0,
          revision: isNum(d.revision) ? d.revision : null,
          targetRevision: isNum(d.targetRevision) ? d.targetRevision : null,
          state: typeof d.state === 'string' ? d.state : '',
          applyStatus: typeof d.applyStatus === 'string' ? d.applyStatus : ''
        };
      });
    }
    /* 单台设备相对于目标修订 want 的状态:applied|pending|failed|offline|superseded|unknown */
    function devStatus(d, want) {
      var as = d.applyStatus;
      if (as !== 'applied' && as !== 'pending' && as !== 'failed' && as !== 'offline') return 'unknown';
      var tr = d.targetRevision;
      if (want !== null && tr !== null) {
        if (tr > want) return 'superseded';
        if (tr < want) return as === 'failed' ? 'failed' : (d.online === false || as === 'offline') ? 'offline' : 'pending';
      }
      if (as === 'applied' && want !== null && (d.revision === null || d.revision < want)) return 'pending';
      return as;
    }
    function depModel(dep) {
      var by = dict();
      arr(dep.devices).forEach(function (d) { (by[d.email.toLowerCase()] = by[d.email.toLowerCase()] || []).push(d); });
      var c = { applied: 0, pending: 0, failed: 0, offline: 0, superseded: 0, unknown: 0 }, none = 0, total = 0, legacy = false;
      var rows = dep.targets.map(function (tg) {
        var want = tg.revision;
        if (want === null) legacy = true;
        var ds = (by[tg.email.toLowerCase()] || []).slice().sort(function (a, b) { return b.lastSeenAt - a.lastSeenAt || a.deviceId.localeCompare(b.deviceId); });
        var items = ds.map(function (d) {
          var w = want !== null ? want : d.targetRevision;
          var st = devStatus(d, w);
          c[st]++; if (st !== 'superseded') total++;
          return { d: d, st: st };
        });
        if (!items.length) none++;
        return { tg: tg, items: items };
      });
      return { rows: rows, c: c, none: none, total: total, legacy: legacy };
    }
    function agoText(ms) { return t('dep.ago', { s: Math.max(0, Math.floor((Date.now() - ms) / 1000)) }); }
    function clockText(ms) {
      var d = new Date(ms), z = function (n) { return ('0' + n).slice(-2); };
      return z(d.getHours()) + ':' + z(d.getMinutes()) + ':' + z(d.getSeconds());
    }
    function paintDeploy() {
      var dep = S.deploy, host = depHost;
      if (!dep || !host) return;
      var list = host.querySelector('.dgx-dl'), top = list ? list.scrollTop : 0;
      var hadFocus = host.contains(document.activeElement);
      host.textContent = '';
      host.appendChild(h('div', { class: 'dgx-ph' },
        h('h3', null, t('dep.title')),
        h('span', { class: 'dgx-chip' }, t('ver', { v: dep.version })),
        h('span', { class: 'dgx-sub' }, dep.at ? t('dep.updated', { time: clockText(dep.at) }) : ''),
        h('button', { type: 'button', class: 'dgx-btn sm', id: 'dgx-dep-refresh', onclick: refreshDeploy }, t('dep.refresh'))));
      if (hadFocus) { var rb = host.querySelector('#dgx-dep-refresh'); if (rb) rb.focus(); }
      if (dep.unsupported) { host.appendChild(h('div', { class: 'dgx-note warn', role: 'status' }, t('dep.unsupported'))); return; }
      if (dep.error) {
        host.appendChild(h('div', { class: 'dgx-note err' }, t('dep.failedReq', { msg: dep.error === true ? t('dep.badData') : dep.error }) + (dep.devices ? ' ' + t('dep.stale', { time: clockText(dep.at) }) : '')));
      }
      if (!dep.devices) {
        if (!dep.error) host.appendChild(h('div', { class: 'dgx-load', style: 'padding:18px 0' }, h('span', { class: 'dgx-spin' }), t('dep.loading')));
        return;
      }
      var m = depModel(dep), c = m.c;
      var pct = function (n) { return m.total ? (100 * n / m.total).toFixed(1) + '%' : '0%'; };
      var bar = h('div', { class: 'dgx-bar2', role: 'progressbar', 'aria-label': t('dep.title'), 'aria-valuemin': '0', 'aria-valuemax': String(m.total || 0), 'aria-valuenow': String(c.applied) },
        h('i', { class: 'a', style: 'width:' + pct(c.applied) }), h('i', { class: 'f', style: 'width:' + pct(c.failed) }), h('i', { class: 'p', style: 'width:' + pct(c.pending) }));
      host.appendChild(bar);
      var sum = h('div', { class: 'dgx-dsum' }, h('span', { class: 'm' }, m.total ? t('dep.progress', { a: c.applied, n: m.total }) : t('dep.progressNone')));
      [['applied', 'ok'], ['pending', ''], ['failed', 'bad'], ['offline', 'g'], ['superseded', 'g'], ['unknown', 'g']].forEach(function (k) {
        if (c[k[0]]) sum.appendChild(h('span', { class: 'dgx-chip ' + k[1] }, t('dep.s.' + k[0]) + ' ' + c[k[0]]));
      });
      if (m.none) sum.appendChild(h('span', { class: 'dgx-chip g' }, t('dep.noDevices', { n: m.none })));
      host.appendChild(sum);
      if (m.legacy) host.appendChild(h('div', { class: 'dgx-note warn', role: 'status' }, t('dep.legacy')));
      var ul = h('ul', { class: 'dgx-dl' });
      m.rows.slice(0, 200).forEach(function (row) {
        var li = h('li', null, h('div', { class: 'dgx-du' }, h('span', { class: 'e', title: row.tg.email }, row.tg.email),
          row.tg.revision !== null ? h('span', { class: 'r' }, t('dep.target', { n: row.tg.revision })) : null));
        if (!row.items.length) li.appendChild(h('div', { class: 'dgx-dd' }, h('span', null, t('dep.noDevice'))));
        row.items.forEach(function (it) {
          var d = it.d, id = d.deviceId;
          li.appendChild(h('div', { class: 'dgx-dd' },
            h('span', { class: 'dgx-od' + (d.online === true ? ' on' : ''), title: d.online === null ? '' : t(d.online ? 'dep.online' : 'dep.offlineDot'), role: 'img', 'aria-label': d.online === null ? t('dep.s.unknown') : t(d.online ? 'dep.online' : 'dep.offlineDot') }),
            id ? h('span', { class: 'i', title: id }, id) : h('span', null, t('dep.deviceNone')),
            h('span', { class: 'dgx-chip ' + ({ applied: 'ok', pending: '', failed: 'bad' }[it.st] || 'g') }, t('dep.s.' + it.st)),
            ZH['dep.st.' + d.state] ? h('span', null, t('dep.st.' + d.state)) : null,
            h('span', { class: 'sp' }),
            d.revision !== null ? h('span', null, t('dep.rev', { n: d.revision })) : h('span', null, t('dep.revNone')),
            h('span', null, d.lastSeenAt ? t('dep.seen', { ago: agoText(d.lastSeenAt) }) : t('dep.never'))));
        });
        ul.appendChild(li);
      });
      host.appendChild(ul);
      if (list) ul.scrollTop = top;
      if (m.rows.length > 200) host.appendChild(h('div', { class: 'dgx-sub', style: 'margin-top:8px' }, t('dep.more', { n: m.rows.length - 200 })));
    }
    function pollWanted() {
      var d = S.deploy;
      return !!(alive && d && !d.unsupported && S.tab === 'publish' && !S.loading && !S.loadError && depHost && depHost.isConnected &&
        document.visibilityState !== 'hidden' && root.isConnected && root.getClientRects().length > 0);
    }
    function stopPoll() {
      clearTimeout(POLL.timer); POLL.timer = 0;
      POLL.req++; POLL.busy = false;
    }
    function syncPoll() {
      if (!alive) return;
      if (S.deploy && !POLL.io && typeof IntersectionObserver === 'function') {
        /* 宿主用 hidden 切换视图时没有事件,靠可见性观察器重新同步 */
        POLL.io = new IntersectionObserver(function () { syncPoll(); });
        POLL.io.observe(root);
      }
      if (!pollWanted()) { if (POLL.timer || POLL.busy) { stopPoll(); paintDeploy(); } return; }
      if (!POLL.timer && !POLL.busy) pollNow();
    }
    function refreshDeploy() {
      var d = S.deploy;
      if (!d) return;
      d.unsupported = false; POLL.fails = 0;
      stopPoll();
      if (pollWanted()) pollNow(); else paintDeploy();
    }
    function pollNow() {
      var dep = S.deploy, my = ++POLL.req;
      POLL.busy = true; POLL.timer = 0;
      function live() { return alive && my === POLL.req && dep === S.deploy; }
      function next() {
        POLL.busy = false;
        if (!pollWanted()) { paintDeploy(); return; }
        var wait = POLL_MS * Math.pow(2, Math.min(POLL.fails, 3));
        POLL.timer = setTimeout(function () { POLL.timer = 0; if (alive && pollWanted()) pollNow(); }, Math.min(wait, 15000));
        paintDeploy();
      }
      Promise.resolve().then(function () { return api('GET', '/live?watch=0'); }).then(function (r) {
        if (!live()) return;
        var ds = cleanDevices(r);
        if (ds) { dep.devices = ds; dep.at = Date.now(); dep.error = null; POLL.fails = 0; }
        else { dep.error = true; POLL.fails++; }
        var m = ds && depModel(dep);
        if (m && m.total && m.c.applied === m.total && !dep.said) { dep.said = true; say(t('dep.allDone', { v: dep.version })); }
        next();
      }, function (e) {
        if (!live()) return;
        if (e && e.status === 404) { dep.unsupported = true; POLL.busy = false; paintDeploy(); return; }
        dep.error = errMsg(e); POLL.fails++;
        next();
      });
    }
    async function publish() {
      if (S.publishing) return;
      var emails = Array.from(S.sel);
      if (!emails.length || S.version === 0) return;
      var v = S.version;
      var note = isDirty() ? t('pub.note') : '';
      if (!(await confirmAsk(t('pub.confirm', { v: v, n: emails.length, list: t('pub.list', { emails: emails }), note: note })))) return;
      if (!alive) return;
      S.publishing = true; S.publishError = ''; S.lastPublish = null;
      renderPanel(true);
      try {
        var r = await api('POST', '/config/publish', { version: v, emails: emails });
        if (!alive) return;
        var n = r && typeof r.published === 'number' ? r.published : emails.length;
        S.lastPublish = { version: v, count: n };
        startDeploy(v, emails, r);
        toast(t('pub.toast', { n: n }), 'success');
        say(t('pub.toast', { n: n }));
      } catch (e) {
        if (!alive) return;
        S.publishError = errMsg(e);
        toast(S.publishError, 'error');
      } finally {
        S.publishing = false;
        if (alive) renderPanel(true);
      }
    }

    /* ───────────── 弹窗 / 预览 ───────────── */
    function openModal(title, bodyEl, footEls) {
      closeModal();
      var prev = document.activeElement;
      var tid = 'dgx-dlg-t';
      var closeBtn = ibtn('x', t('act.close'), function () { closeModal(); });
      var titleH = h('h2', { id: tid }, title);
      var dlg = h('div', { class: 'dgx-dlg', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': tid },
        h('div', { class: 'dgx-dh' }, titleH, footEls || null, closeBtn),
        h('div', { class: 'dgx-db' }, bodyEl));
      var ov = h('div', { class: 'dgx-ov' }, dlg);
      ov.addEventListener('mousedown', function (e) { if (e.target === ov) closeModal(); });
      ov.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') { e.stopPropagation(); closeModal(); return; }
        if (e.key !== 'Tab') return;
        var f = Array.prototype.filter.call(dlg.querySelectorAll('button,input,select,textarea,[tabindex]'), function (x) { return !x.disabled && x.tabIndex >= 0 && !x.hidden; });
        if (!f.length) return;
        var first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      });
      modalHost.appendChild(ov);
      main.setAttribute('inert', '');
      modal = { ov: ov, prev: prev, titleEl: titleH, closeBtn: closeBtn, relabel: null };
      closeBtn.focus();
      return modal;
    }
    function closeModal() {
      if (!modal) return;
      var m = modal; modal = null;
      if (m.ov.parentNode) m.ov.parentNode.removeChild(m.ov);
      main.removeAttribute('inert');
      if (m.prev && m.prev.focus && document.contains(m.prev)) m.prev.focus();
    }
    function copyText(txt) {
      function fallback() {
        var ta = h('textarea', { style: 'position:fixed;left:-9999px;top:0' });
        ta.value = txt;
        modalHost.appendChild(ta);
        ta.select();
        var ok = false;
        try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
        modalHost.removeChild(ta);
        return ok;
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard.writeText(txt).then(function () { return true; }, function () { return fallback(); });
      }
      return Promise.resolve(fallback());
    }
    /* 隐藏态预览:把密码换成占位值后交给同一个服务端渲染,真实密码根本不会进入隐藏态内容;
     * 只有勾选「显示密码」才会用真实配置再请求一次,取消勾选立即丢弃。 */
    var MASK_PASSWORD = '********';
    function maskedPayload(cfg) {
      var c = clone(cfg);
      c.nodes.forEach(function (n) { if (str(n.password)) n.password = MASK_PASSWORD; });
      return c;
    }
    function openPreview(source) {
      if (S.loading || S.loadError) return;
      var payload = serialize(source === 'saved' ? S.saved : S.draft);
      var hasSecret = payload.nodes.some(function (n) { return !!str(n.password); });
      var maskedCfg = hasSecret ? maskedPayload(payload) : payload;
      var reveal = false, shown = '';
      var ent = { masked: { st: 'loading' }, raw: null };
      var body = h('div');
      var pre = h('pre', { class: 'dgx-pre dgx-mono', tabindex: '0', 'aria-label': t('pv.aria') });
      var revealBox = h('input', { type: 'checkbox' });
      var revealText = h('span');
      var revealLbl = h('label', { class: 'dgx-nr', style: 'margin-right:6px' }, revealBox, revealText);
      var copyLbl = h('span');
      var copyBtn = h('button', { type: 'button', class: 'dgx-btn sm', disabled: true }, icon('copy'), copyLbl);
      revealLbl.hidden = true;
      var m = openModal('', body, [revealLbl, copyBtn]);
      function render() {
        var e = reveal ? ent.raw : ent.masked;
        shown = '';
        body.textContent = '';
        if (!e || e.st === 'loading') {
          body.appendChild(h('div', { class: 'dgx-load' }, h('span', { class: 'dgx-spin' }), t('pv.generating')));
        } else if (e.st === 'error') {
          body.appendChild(h('div', { class: 'dgx-note err', role: 'alert' }, e.msg));
        } else {
          shown = e.yaml;
          pre.textContent = shown;
          body.appendChild(pre);
        }
        revealLbl.hidden = !hasSecret || ent.masked.st !== 'ready';
        copyBtn.disabled = !shown;
        copyLbl.textContent = hasSecret && !reveal ? t('pv.copyMasked') : t('pv.copy');
      }
      /* 弹窗内的静态文案;切换语言时由 setLanguage 重新调用 */
      function relabel() {
        m.titleEl.textContent = source === 'saved' ? t('pv.titleSaved', { v: S.version }) : t('pv.title');
        m.closeBtn.title = t('act.close');
        m.closeBtn.setAttribute('aria-label', t('act.close'));
        pre.setAttribute('aria-label', t('pv.aria'));
        revealText.textContent = t('pv.reveal');
        render();
      }
      m.relabel = relabel;
      function fetchYaml(isRaw) {
        var key = isRaw ? 'raw' : 'masked';
        var slot = { st: 'loading' };
        ent[key] = slot;
        api('POST', '/config/preview', { config: isRaw ? payload : maskedCfg }).then(function (r) {
          if (!alive || modal !== m || ent[key] !== slot) return;
          slot.st = 'ready'; slot.yaml = r && typeof r.yaml === 'string' ? r.yaml : '';
          render();
        }, function (e) {
          if (!alive || modal !== m || ent[key] !== slot) return;
          slot.st = 'error'; slot.msg = errMsg(e);
          render();
        });
      }
      revealBox.addEventListener('change', function () {
        reveal = revealBox.checked;
        if (reveal) { fetchYaml(true); }
        else { ent.raw = null; pre.textContent = ''; }
        render();
      });
      /* 复制的永远是当前显示的内容:隐藏态只复制隐藏后的 YAML */
      copyBtn.addEventListener('click', function () {
        if (!shown) return;
        var masked = hasSecret && !reveal;
        copyText(shown).then(function (ok) {
          toast(ok ? (masked ? t('pv.copiedMasked') : t('pv.copied')) : t('pv.copyFailed'), ok ? 'success' : 'error');
        });
      });
      relabel();
      fetchYaml(false);
    }

    /* ───────────── 加载 / 保存 / 撤销 ───────────── */
    function adopt(version, cfg) {
      S.version = version; S.base = version;
      S.saved = cfg; S.savedJSON = JSON.stringify(serialize(cfg));
      S.draft = normalize(clone(serialize(cfg)));
    }
    async function load() {
      S.loading = true; S.loadError = '';
      paintHead(); renderPanel();
      try {
        var r = await api('GET', '/config');
        if (!alive) return;
        var cfg = normalize(r && r.config);
        var ver = r && typeof r.version === 'number' ? r.version : 0;
        adopt(ver, cfg);
        var d = readDraft();
        S.banner = null;
        /* 旧版本会写入去掉密码的草稿;恢复它会在保存时悄悄清掉密码,直接丢弃 */
        if (d && d.stripped) { dropDraft(); d = null; }
        if (d) {
          var dcfg = normalize(d.config);
          if (JSON.stringify(serialize(dcfg)) !== S.savedJSON) {
            S.draft = dcfg;
            S.base = d.base;
            /* 切换语言重新挂载时交接的草稿:静默恢复,不弹「已恢复」横幅(服务端版本变了则仍然提示) */
            var handed = HANDOFF !== null && HANDOFF === d.raw;
            if (!handed || d.base !== ver) {
              var when = new Date(d.at || Date.now());
              var hh = ('0' + when.getHours()).slice(-2) + ':' + ('0' + when.getMinutes()).slice(-2);
              S.banner = {
                kind: d.base !== ver ? 'warn' : 'info',
                key: 'bn.restored', p: { time: hh, base: d.base, ver: ver },
                actions: [{ k: 'bn.discard', run: discardDraft }]
              };
            }
          } else dropDraft();
        }
        HANDOFF = null;
      } catch (e) {
        if (!alive) return;
        S.loadError = errMsg(e);
      }
      S.loading = false;
      V = validate(S.draft, t);
      paintHead(); paintBanner(); paintTabs(); renderPanel();
    }
    async function discardDraft() {
      if (!(await confirmAsk(t('ld.discardConfirm')))) return;
      if (!alive) return;
      dropDraft();
      S.banner = null;
      load();
    }
    async function revert() {
      if (!isDirty()) return;
      if (!(await confirmAsk(S.version > 0 ? t('rv.confirm', { v: S.version }) : t('rv.confirmBlank')))) return;
      if (!alive) return;
      S.draft = normalize(clone(serialize(S.saved)));
      S.showAll = false;
      dropDraft();
      S.banner = null;
      paintBanner(); paintHead(); renderPanel();
      toast(t('rv.done'), 'success');
    }
    async function save() {
      if (S.loading || S.loadError || S.saving) return;
      if (!isDirty()) return;
      S.showAll = true;
      paintIssues();
      var payload = serialize(S.draft);
      var sent = JSON.stringify(payload);
      S.saving = true;
      paintHead();
      try {
        var r = await api('PUT', '/config', { version: S.base, config: payload });
        if (!alive) return;
        var cfg = normalize(r && r.config ? r.config : payload);
        S.version = r && typeof r.version === 'number' ? r.version : S.base + 1;
        S.base = S.version;
        S.saved = cfg;
        S.savedJSON = JSON.stringify(serialize(cfg));
        var unchanged = JSON.stringify(serialize(S.draft)) === sent;
        if (unchanged && S.savedJSON !== sent) { S.draft = normalize(clone(serialize(cfg))); }
        S.banner = null;
        persistNow();
        paintBanner();
        var n = V.list.length;
        toast(n ? t('sv.doneIssues', { v: S.version, n: n }) : t('sv.done', { v: S.version }), 'success');
        say(t('sv.done', { v: S.version }));
        S.saving = false;
        paintHead(); paintTabs();
        if (unchanged && S.savedJSON !== sent) renderPanel(true); else paintIssues();
        if (S.tab === 'publish') renderPanel(true);
      } catch (e) {
        if (!alive) return;
        S.saving = false;
        var msg = errMsg(e);
        toast(msg, 'error');
        await diagnoseSaveFailure(msg);
        paintHead();
      }
    }
    async function diagnoseSaveFailure(msg) {
      try {
        var r = await api('GET', '/config');
        if (!alive) return;
        if (r && typeof r.version === 'number' && r.version !== S.base) {
          var remote = { version: r.version, config: normalize(r.config) };
          setBanner({
            kind: 'warn',
            key: 'bn.conflict', p: { ver: r.version, base: S.base },
            actions: [
              { k: 'bn.loadLatest', run: function () { takeRemote(remote); } },
              { k: 'bn.keepOverwrite', run: function () { rebase(remote); } }
            ]
          });
          return;
        }
      } catch (e) { /* 回退到普通错误 */ }
      setBanner({ kind: 'err', key: 'bn.saveFailed', p: { msg: msg }, actions: [{ k: 'bn.retry', run: save }] });
    }
    async function takeRemote(remote) {
      if (isDirty() && !(await confirmAsk(t('sv.takeConfirm', { v: remote.version })))) return;
      if (!alive) return;
      adopt(remote.version, remote.config);
      dropDraft();
      S.banner = null;
      paintBanner(); paintHead(); paintTabs(); renderPanel();
    }
    function rebase(remote) {
      S.version = remote.version; S.base = remote.version;
      S.saved = remote.config; S.savedJSON = JSON.stringify(serialize(remote.config));
      S.banner = { kind: 'info', key: 'bn.rebased', p: { v: remote.version } };
      persistNow();
      paintBanner(); paintHead(); renderPanel(true);
    }

    /* ── 原地切换语言:草稿、展开状态、焦点、弹窗都保持 ── */
    function setLanguage(next) {
      if (!alive) return;
      var nl = normLang(next);
      if (nl === lang) return;
      lang = nl;
      t = makeT(lang);
      root.className = 'dgx' + (lang === 'en' ? ' en' : '');
      root.setAttribute('lang', lang === 'en' ? 'en' : 'zh-CN');
      titleEl.textContent = t('title');
      btnPreview.textContent = t('btn.preview');
      btnRevert.textContent = t('btn.revert');
      tabsEl.setAttribute('aria-label', t('tabs.label'));
      V = validate(S.draft, t);
      paintHead(); paintBanner(); paintTabs();
      renderPanel(true);
      if (modal && modal.relabel) modal.relabel();
    }

    /* ── 启动 ── */
    paintHead();
    paintTabs();
    load();

    function cleanup(arg) {
      /* 默认(登出/会话失效):停止写入并清除草稿,避免泄漏到下一个登录。
       * 切换语言重新挂载 / 刷新页面前传 { keepDraft: true }:草稿完整写入后保留,下一次挂载原样恢复。 */
      var keep = arg === true || arg === 'keepDraft' || arg === 'language' || arg === 'remount' ||
        !!(arg && typeof arg === 'object' && !arg.type && (arg.keepDraft === true || arg.preserveDraft === true ||
          arg.reason === 'language' || arg.reason === 'remount' || arg.reason === 'reload'));
      if (keep) {
        HANDOFF = persistNow();
        /* 还在加载时没有可写的内容,但存储里已有的草稿同样要原样保留 */
        if (!HANDOFF && S.loading) { try { HANDOFF = sessionStorage.getItem(DRAFT_KEY); } catch (e) { HANDOFF = null; } }
      }
      alive = false;
      clearTimeout(persistTimer); persistTimer = 0;
      stopPoll(); S.deploy = null; depHost = null;
      if (POLL.io) { try { POLL.io.disconnect(); } catch (e) { /* ignore */ } POLL.io = null; }
      window.removeEventListener('beforeunload', onBeforeUnload);
      window.removeEventListener('pagehide', pageHide);
      document.removeEventListener('visibilitychange', onVisibility);
      root.removeEventListener('keydown', onKey);
      if (!keep) dropDraft();
      closeModal();
      cleanups.forEach(function (f) { try { f(); } catch (e) { /* ignore */ } });
      if (root.parentNode) root.parentNode.removeChild(root);
    }
    cleanup.setLanguage = setLanguage;
    return cleanup;
  };
})();
