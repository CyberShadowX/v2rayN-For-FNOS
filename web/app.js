const $ = (id) => document.getElementById(id)
const READ_TIMEOUT = 15000
const NETWORK_TIMEOUT = 90000
const ACTION_TIMEOUT = 1200000
let session = null
let identity = null
let status = {}
let statusFresh = false
let statusEpoch = 0
let statusSequence = 0
let appliedSequence = 0
let statusReaders = 0
let busyAction = ''
let rfb = null
let desktopEpoch = 0
let reconnectTimer = null
let reconnectCount = 0
let pollTimer = null
let toastTimer = null
let checkResult = null
let fastPoll = null
let pasteFallback = null
let tipButton = null
let tipTimer = null
const isV2 = () => identity?.app === 'v2rayn'
const pasteModifiers = new Set()

function setIdentity(value) {
  if (!['v2rayn', 'clash'].includes(value?.app)) return
  identity = { app: value.app, title: value.title || (value.app === 'v2rayn' ? 'v2rayN' : 'Clash Verge Rev') }
  document.title = identity.title
  document.querySelectorAll('[data-app-title]').forEach((node) => { node.textContent = identity.title })
  const v2rayn = identity.app === 'v2rayn'
  $('update-geo').hidden = !v2rayn
  $('update-scope').hidden = !v2rayn
  $('proxy-advice').textContent = v2rayn ? '不改变系统代理' : '关闭'
  $('routing-advice').textContent = v2rayn ? 'V4 绕过大陆' : '规则模式（Rule）'
  $('import-format').replaceChildren(new Option('机场订阅链接', 'subscription'),
    v2rayn ? new Option('节点分享链接（每行一条）', 'share-links') : new Option('Clash / Mihomo YAML', 'clash'))
  renderImport()
}

function maskUrl(masked = true) {
  $('subscription-url').type = masked ? 'password' : 'text'
  $('show-url').textContent = masked ? '显示' : '隐藏'
  $('show-url').setAttribute('aria-pressed', String(!masked))
}

function renderImport() {
  const subscription = $('import-format').value === 'subscription'
  $('subscription-field').hidden = !subscription
  $('import-content').hidden = subscription
  maskUrl()
  $('import-result').textContent = $('import-error').textContent = ''
  $('import-format-note').textContent = subscription
    ? (isV2() ? '先关闭弹窗，点一下节点列表，避开搜索框。添加后到「订阅分组」更新订阅。'
      : '请用 Clash 格式的订阅链接。添加后到「订阅」选择配置，再到「代理」选节点。')
    : (isV2() ? '支持 VMess、VLESS、Trojan、Shadowsocks 等。请在原版窗口确认导入结果。'
      : '需包含 proxies 列表。应用配置会重启客户端，请先保存正在编辑的内容。')
  $('import-content').placeholder = isV2() ? '粘贴节点分享链接，每行一条' : '粘贴 Clash / Mihomo YAML 配置'
  $('import-submit').textContent = subscription ? '添加订阅' : isV2() ? '发送至客户端' : '导入并应用'
}

function hideTip() {
  clearTimeout(tipTimer)
  tipButton?.removeAttribute('aria-describedby')
  tipButton = null
  $('setting-tip').hidden = true
}

function showTip(button) {
  hideTip()
  const tips = {
    tun: '打开上方开关后，飞牛封装会用独立 TUN 接管 NAS 和 Docker。客户端内置 TUN 保持关闭，避免两套虚拟网卡争用路由。',
    proxy: isV2() ? '选「不改变系统代理」。如果曾选过自动配置，先清除系统代理再切回来。这里不会改变你电脑的代理。'
      : '关闭 Clash 系统代理。它只影响读取桌面代理的程序，NAS 服务和容器由上方开关统一接管。',
    routing: isV2() ? '日常选 V4 绕过大陆，按规则分流。临时让进入客户端的流量都走节点时选全局代理。V4 是规则版本。'
      : '日常用规则模式，分流取决于订阅的 rules。全局模式要给 GLOBAL 选节点。直连模式会绕过节点。'
  }
  tipButton = button
  const tip = $('setting-tip')
  tip.textContent = tips[button.dataset.tip]
  tip.hidden = false
  button.setAttribute('aria-describedby', tip.id)
  positionTip()
}

function positionTip() {
  if (!tipButton) return
  const tip = $('setting-tip')
  const rect = tipButton.getBoundingClientRect()
  const bounds = tipButton.closest('.management').getBoundingClientRect()
  if (rect.bottom < Math.max(bounds.top, 0) || rect.top > Math.min(bounds.bottom, innerHeight)) return hideTip()
  const beside = rect.left > tip.offsetWidth + 24
  const x = beside ? rect.left - tip.offsetWidth - 8 : rect.left - 16
  const y = beside ? rect.top + (rect.height - tip.offsetHeight) / 2
    : rect.top > tip.offsetHeight + 16 ? rect.top - tip.offsetHeight - 6 : rect.bottom + 6
  tip.style.left = Math.max(10, Math.min(document.documentElement.clientWidth - tip.offsetWidth - 12, x)) + 'px'
  tip.style.top = Math.max(8, Math.min(innerHeight - tip.offsetHeight - 8, y)) + 'px'
}

function toast(message, error = false) {
  clearTimeout(toastTimer)
  $('toast').textContent = message
  $('toast').classList.toggle('error', error)
  $('toast').hidden = false
  toastTimer = setTimeout(() => { $('toast').hidden = true }, error ? 9000 : 5000)
}

async function api(path, { method = 'GET', body, allowUnauthorized = false, timeout = READ_TIMEOUT } = {}) {
  const requestSession = session
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method === 'POST' && session?.csrf) headers['X-CSRF-Token'] = session.csrf
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeout)
  let response, data
  try {
    response = await fetch(path, { method, headers, credentials: 'same-origin', cache: 'no-store',
      signal: controller.signal, body: body === undefined ? undefined : JSON.stringify(body) })
    data = await response.json()
  } catch (cause) {
    const error = new Error(controller.signal.aborted
      ? '请求未及时返回，结果需要重新确认'
      : '暂时无法读取应用响应，请重新确认状态')
    error.uncertain = true
    throw error
  } finally { clearTimeout(timer) }
  if (response.status === 401 && !allowUnauthorized) {
    // A late response for an old session must not log out a newly signed-in one.
    if (session === requestSession) expire('登录已过期，请重新登录')
    const error = new Error('登录已过期，请重新登录')
    error.authExpired = true
    throw error
  }
  if (!response.ok && !(allowUnauthorized && response.status === 401)) {
    throw new Error(data.error || `操作未完成（${response.status}）`)
  }
  return data
}

function showLogin(notice = '') {
  hideTip()
  resetPaste()
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {})
  session = null
  status = {}
  statusFresh = false
  busyAction = ''
  statusEpoch++
  desktopEpoch++
  checkResult = null
  clearInterval(pollTimer)
  clearInterval(fastPoll)
  clearTimeout(reconnectTimer)
  rfb?.disconnect()
  rfb = null
  $('workspace').hidden = true
  $('login').hidden = false
  $('password').value = ''
  $('import-content').value = ''
  $('subscription-url').value = ''
  maskUrl()
  $('import-error').textContent = $('import-result').textContent = ''
  $('password-form').reset()
  $('password-error').textContent = ''
  $('login-error').textContent = ''
  $('login-notice').textContent = notice
  updateControls()
}

function expire(notice) {
  // Open access has no login form: a new session is issued again without a password.
  const open = Boolean(session?.open_access)
  showLogin(notice)
  if (open) bootstrap(notice)
}

async function bootstrap(notice = '') {
  try {
    const result = await api('/api/session', { allowUnauthorized: true })
    setIdentity(result)
    if (result.authenticated) await enterWorkspace()
    else { if (notice) $('login-notice').textContent = notice; updateControls() }
  } catch (_) { $('login-error').textContent = '无法连接应用，请刷新页面重试' }
}

function renderAccess() {
  const open = Boolean(session?.open_access)
  $('access-note').textContent = open
    ? '当前免密码：在局域网和 Tailscale 内直接打开，公网访问始终被拒绝；经 NAS 本机、容器或反向代理转发的访问不被接受。需要时可在下面设置一个密码。'
    : '当前需要访问密码。可在下面修改密码，或改为免密码。'
  $('current-password-field').hidden = open
  $('open-access').hidden = open
  $('logout').hidden = open
}

async function enterWorkspace() {
  session = await api('/api/session')
  setIdentity(session)
  renderAccess()
  status = {}
  checkResult = null
  statusFresh = false
  statusEpoch++
  $('login').hidden = true
  $('workspace').hidden = false
  $('password').value = ''
  $('login-notice').textContent = ''
  renderStatus()
  await refreshStatus().catch((error) => { if (!error.authExpired) toast(error.message, true) })
  if (!session) return
  connectDesktop()
  clearInterval(pollTimer)
  clearInterval(fastPoll)
  pollTimer = setInterval(() => { if (!status.updating) refreshStatus().catch(() => {}) }, 4000)
  fastPoll = setInterval(() => { if (status.updating && !statusReaders) refreshStatus().catch(() => {}) }, 1000)
}

function networkView() {
  const lastChecked = status.network_active === true
  const otherOwner = status.network_owner && status.network_owner !== session?.app
  const phase = status.network_operation || status.network_phase || (lastChecked ? 'active' : 'stopped')
  const pending = busyAction === 'network_on' ? 'starting' : busyAction === 'network_off' ? 'stopping'
    : ['starting', 'stopping'].includes(phase) ? phase : ''
  if (!statusFresh) return { kind: 'unknown', label: '状态待确认', hint: '重新读取后才能操作', checked: lastChecked,
    note: '当前未能确认网络接管状态；正在查询，尚不能判断操作是否已完成。', blocked: true, pending: Boolean(pending) }
  if (otherOwner) {
    const owner = status.network_owner === 'v2rayn' ? 'v2rayN' : 'Clash Verge Rev'
    return { kind: 'other', label: '其他客户端接管', hint: `当前由 ${owner} 接管`, checked: false,
      note: `请先在 ${owner} 中关闭 NAS 网络，再切换到本应用。`, blocked: true, pending: false }
  }
  if (pending) return { kind: 'pending', label: pending === 'starting' ? '正在启用…' : '正在关闭…',
    hint: '请等待后台确认，期间不能重复切换', checked: lastChecked,
    note: '操作完成后会按后台实际状态更新开关。局域网与远程管理连接保留保护规则。', blocked: true, pending: true }
  if (phase === 'reconnecting' && !status.network_needs_recovery) {
    return { kind: phase, label: '内核重连中', hint: '正在等待桌面代理恢复', checked: false, pending: true, blocked: true,
      note: '暂时保留接管规则，外网可能短暂中断。持续断开将恢复直连。' }
  }
  if (phase === 'retrying' && status.network_cleanup_verified && !status.network_needs_recovery) {
    return { kind: phase, label: '等待恢复', hint: '桌面代理就绪后自动接管', checked: false, pending: true, blocked: true,
      note: '当前已恢复直连。90 秒内连续两次检测正常后，将尝试恢复接管。' }
  }
  if (status.network_needs_recovery || (!lastChecked && status.network_cleanup_verified === false)) {
    return { kind: 'recovery', label: '待恢复', hint: '网络收尾尚未确认', checked: lastChecked,
      note: '请稍后重新确认状态；如持续未恢复，查看恢复与维护及使用说明。', blocked: true, pending: false }
  }
  if (!['active', 'stopped', 'error', 'idle', 'none'].includes(phase) || (phase === 'active' && !lastChecked)) {
    return { kind: 'unknown', label: '状态待确认', hint: '后台状态尚未确定', checked: lastChecked,
      note: '请重新读取实际状态后再操作。', blocked: true, pending: false }
  }
  return { kind: lastChecked ? 'on' : 'off', label: lastChecked ? '已启用' : '未启用',
    hint: lastChecked ? '正在接管 NAS 本机与 Docker' : '选好节点后开启，接管 NAS 和 Docker', checked: lastChecked,
    note: status.network_error?.includes('Desktop SOCKS service disconnected')
      ? '桌面代理服务已断开，当前直连。请确认节点可用后重新开启。'
      : status.network_error || '局域网和远程管理连接按系统保护规则直连。', blocked: false, pending: false }
}

function updateControls() {
  const locked = Boolean(busyAction || status.updating)
  document.querySelectorAll('[data-mutation]').forEach((button) => { button.disabled = locked || !session })
  const view = networkView()
  $('network-toggle').disabled = locked || view.blocked || !session
  $('cancel-recovery').hidden = !['reconnecting', 'retrying'].includes(view.kind)
  $('cancel-recovery').disabled = Boolean(busyAction) || !session
  $('network-toggle').setAttribute('aria-disabled', String($('network-toggle').disabled))
  $('status-refresh').disabled = statusReaders > 0 || busyAction === 'password' || !session
  $('logout').disabled = Boolean(busyAction)
  $('password-submit').textContent = busyAction === 'password' ? '正在保存…'
    : session?.open_access ? '设置访问密码' : '修改访问密码'
  for (const input of $('password-form').querySelectorAll('input')) input.disabled = busyAction === 'password'
  $('import-format').disabled = busyAction === 'import' || !identity
  $('import-content').disabled = busyAction === 'import'
  $('subscription-url').disabled = busyAction === 'import'
  $('show-url').disabled = busyAction === 'import'
  $('paste-open').disabled = $('paste-send').disabled = locked || !session || !$('desktop-placeholder').hidden
}

function formatTime(value) {
  if (value && typeof value === 'object') {
    const when = value.finished_at ? formatTime(value.finished_at) : ''
    return [updateSummary(value).label, when].filter(Boolean).join(' · ')
  }
  if (!value) return '暂无'
  const date = new Date(typeof value === 'number' && value < 1e12 ? value * 1000 : value)
  return Number.isNaN(date.valueOf()) ? String(value).slice(0, 70) : date.toLocaleString('zh-CN', { hour12: false })
}

function componentSummary(data, checking) {
  const items = []
  let changes = 0
  function program(label, current, next, available) {
    if (available) changes++
    const text = available ? (current || '未安装') + ' → ' + next : current || '未安装'
    items.push([label, text, available ? (checking ? 'pending' : 'changed') : ''])
  }
  const client = checking ? data.current : data.previous_version
  const nextClient = checking ? data.latest : data.version
  program('v2rayN', client, nextClient, checking ? data.client_available : nextClient !== client)
  for (const [key, label] of [['xray', 'Xray'], ['mihomo', '客户端 Mihomo'], ['sing_box', 'sing-box']]) {
    const row = data.client_cores[key]
    program(label, row.current, row.latest, row.available)
  }
  const helper = checking ? data.network_current : data.previous_network_version
  const nextHelper = checking ? data.network_latest : data.network_version
  program('NAS 接管组件', helper, nextHelper, checking ? data.network_available : helper !== nextHelper)
  if (checking) {
    items.push(['GeoFiles', '一键更新时核对', ''])
    return { label: changes ? changes + ' 项可更新' : '程序已是最新', items,
      note: '已核对 5 项程序。点击“一键更新”时再下载并校验 GeoFiles。' }
  }
  const geo = data.geo
  if (geo.error) {
    items.push(['GeoFiles', geo.skipped ? '自定义源，已跳过' : '失败，保留原文件', 'pending'])
    const failed = data.result === 'failed'
    return { label: geo.skipped ? '规则已跳过' : failed ? 'GeoFiles 更新失败' : '部分完成', kind: failed ? 'error' : 'warn', items,
      note: (changes ? '已更新 ' + changes + ' 项程序。' : '程序已检查。') +
        (geo.skipped ? '' : '已保留原规则。') + geo.error }
  }
  items.push(['GeoFiles', geo.total + '/' + geo.total + ' · 更新 ' + geo.changed + ' 个', geo.changed ? 'changed' : ''])
  const restart = data.result === 'updated' ? '已重载客户端。' : '桌面未重启。'
  return { label: data.result === 'current' ? '已是最新' : '更新成功', items,
    note: data.result === 'current' ? '6 项均无变化，GeoFiles 已校验 ' + geo.total + '/' + geo.total + '。无需重启。'
      : (changes ? '已更新 ' + changes + ' 项程序。' : '') + 'GeoFiles 已校验 ' + geo.total + '/' + geo.total +
        (geo.changed ? '，更新 ' + geo.changed + ' 个文件。' : '，无变化。') + restart }
}

function updateSummary(last) {
  if (last.client_cores && last.geo && (last.success || last.result === 'partial' ||
      (last.result === 'failed' && last.stage === 'GeoFiles' && last.geo.error))) {
    return componentSummary(last, false)
  }
  const geo = last.kind === 'geo' ? 'GeoFiles ' : ''
  if (last.success !== true) {
    const label = { rolled_back: '更新失败，已回滚', recovery_failed: '恢复未完成', interrupted: '更新中断' }[last.result] || geo + '更新失败'
    return { label, kind: 'error', note: [last.stage, last.error || '请检查节点和当前版本后重试。'].filter(Boolean).join(' · ') }
  }
  const change = (before, after) => before && before !== after ? `${before} → ${after}` : after
  const client = change(last.previous_version, last.version)
  const helper = change(last.previous_network_version, last.network_version)
  switch (last.result) {
    case 'rollback':
      return { label: '已回滚', note: last.network_only ? `已恢复网络组件 ${helper}，桌面保持运行。` : `已恢复客户端 ${client}、网络组件 ${helper} 和配置。` }
    case 'current':
      return { label: '已是最新', note: '客户端与网络组件均已是最新稳定版，无需重启。' }
    case 'network_updated':
      return { label: '更新成功', note: `网络组件 ${helper}。桌面未重启，节点和配置保持不变。` }
    case 'geo_updated':
    case 'geo_current':
      return { label: last.changed ? 'GeoFiles 更新成功' : 'GeoFiles 已是最新',
        note: `已校验 ${last.total}/${last.total}，更新 ${last.changed} 个文件。` +
          (last.changed ? '新规则在内核下次重载时生效。' : '无需重启。') }
    default:
      return { label: '更新成功', note: [client && '客户端 ' + client, helper && '网络组件 ' + helper].filter(Boolean).join('，') || '客户端已更新。' }
  }
}

function renderUpdate() {
  const last = status.last_update
  const versions = [status.version && '客户端 ' + status.version, status.network_version && '网络组件 ' + status.network_version]
  $('update-versions').textContent = versions.filter(Boolean).join(' · ') || '检查客户端和网络组件的官方稳定版。'
  let summary = { label: '未检查', note: session?.app === 'v2rayn'
    ? '先下载并校验，按需重载一次。节点和设置会保留。'
    : '仅下载有变化的组件，保留节点与设置。' }
  let showTime = false
  if (!statusFresh) summary = { label: '状态待确认', kind: 'warn', note: '正在读取实际更新结果。' }
  else if (status.updating) summary = { label: '正在更新…', kind: 'warn', note: status.update_stage || '正在检查版本，请稍候。' }
  else if (busyAction === 'check_update') summary = { label: '正在检查…', note: '正在读取官方稳定版信息。' }
  else if (['update','update_geo'].includes(busyAction) && !checkResult) {
    summary = { label: '正在更新…', kind: 'warn', note: '正在提交更新请求。' }
  }
  else if (checkResult) summary = checkResult
  else if (last && typeof last === 'object') {
    summary = updateSummary(last)
    showTime = Boolean(last.finished_at)
  }
  $('update-state').textContent = summary.label
  $('update-state').className = 'state-label ' + (summary.kind || (showTime ? 'active' : ''))
  $('update-note').textContent = summary.note
  $('update-note').classList.toggle('error', summary.kind === 'error')
  $('update-details').hidden = !summary.items
  const rows = $('update-items')
  if (rows.dataset.content !== JSON.stringify(summary.items || [])) {
    rows.dataset.content = JSON.stringify(summary.items || [])
    rows.replaceChildren(...(summary.items || []).map(([name, text, style]) => {
      const row = document.createElement('div')
      const title = document.createElement('dt')
      const value = document.createElement('dd')
      title.textContent = name
      value.textContent = text
      value.className = style
      row.append(title, value)
      return row
    }))
  }
  $('update-time').hidden = !showTime
  $('update-time').textContent = showTime ? '最近操作 · ' + formatTime(last.finished_at) : ''
}

function renderStatus() {
  const view = networkView()
  $('version-chip').textContent = status.version ? `上游 ${status.version}` : '版本待确认'
  $('network-chip').textContent = view.kind === 'on' ? '本机 + Docker 已接管'
    : view.kind === 'off' ? '网络接管未启用' : view.kind === 'other' ? view.hint : view.label
  $('network-chip').className = `chip${view.kind === 'on' ? ' active' : view.pending || ['unknown','recovery'].includes(view.kind) ? ' warn' : ''}`
  $('network-state').textContent = view.label
  $('network-state').className = `state-label${view.kind === 'on' ? ' active' : view.pending || ['unknown','recovery'].includes(view.kind) ? ' warn' : ''}`
  $('network-control-hint').textContent = view.hint
  $('network-note').textContent = view.note
  const toggle = $('network-toggle')
  toggle.classList.toggle('is-on', view.checked)
  toggle.classList.toggle('is-unknown', ['unknown', 'recovery'].includes(view.kind))
  toggle.setAttribute('aria-checked', String(view.checked))
  toggle.setAttribute('aria-busy', String(view.pending))
  toggle.setAttribute('aria-label', `网络接管，${view.label}`)
  toggle.dataset.state = view.kind
  $('status-refresh').hidden = !['unknown', 'recovery'].includes(view.kind)
  $('gui-state').textContent = statusFresh ? (status.gui_running ? '正在运行' : '未运行') : '待确认'
  $('last-update').textContent = formatTime(status.last_update)
  renderUpdate()
  $('supervisor-message').textContent = statusFresh ? (status.message || '') : '管理状态暂未确认，图形桌面可独立连接。'
  updateControls()
}

async function refreshStatus() {
  if (!session) return
  const epoch = statusEpoch
  const sequence = ++statusSequence
  statusReaders++
  updateControls()
  try {
    const next = await api('/api/status')
    if (!session || epoch !== statusEpoch || sequence < appliedSequence) return
    if (typeof next.network_active !== 'boolean' || (next.app && next.app !== session.app)
        || (next.network_owner != null && !['v2rayn', 'clash'].includes(next.network_owner))) {
      throw new Error('应用返回的网络状态尚不能确认')
    }
    appliedSequence = sequence
    if (next.updating || next.last_update?.finished_at !== status.last_update?.finished_at) checkResult = null
    status = next
    statusFresh = true
    renderStatus()
    return next
  } catch (error) {
    if (session && epoch === statusEpoch && sequence >= appliedSequence) {
      appliedSequence = sequence
      statusFresh = false
      renderStatus()
    }
    throw error
  } finally { statusReaders--; updateControls() }
}

function desktopState(message, kind = 'waiting') {
  $('desktop-status').textContent = message
  $('desktop-dot').className = `status-dot${kind === 'active' ? ' active' : kind === 'error' ? ' error' : ''}`
  if (kind !== 'active') resetPaste()
  updateControls()
}

async function connectDesktop() {
  if (!session) return
  const epoch = ++desktopEpoch
  clearTimeout(reconnectTimer)
  const previous = rfb
  rfb = null
  previous?.disconnect()
  $('desktop-placeholder').hidden = false
  desktopState('正在连接图形桌面')
  try {
    const { default: RFB } = await import('/novnc/core/rfb.js')
    if (!session || epoch !== desktopEpoch) return
    const url = new URL('/vnc', location.href)
    url.protocol = 'wss:'
    const client = new RFB($('desktop'), url.href, { credentials: { password: session.vnc_password } })
    rfb = client
    client.scaleViewport = true
    client.resizeSession = false
    client.showDotCursor = true
    client.background = '#172231'
    client.addEventListener('connect', () => {
      if (rfb !== client) return
      reconnectCount = 0
      $('desktop-placeholder').hidden = true
      desktopState('图形桌面已连接', 'active')
    })
    client.addEventListener('credentialsrequired', () => { client.sendCredentials({ password: session?.vnc_password }) })
    client.addEventListener('disconnect', () => {
      if (rfb !== client || !session) return
      $('desktop-placeholder').hidden = false
      desktopState(status.updating ? '客户端正在更新，完成后自动重连' : '图形桌面已断开，正在重连')
      if (++reconnectCount <= 15) reconnectTimer = setTimeout(connectDesktop, 3000)
      else desktopState('桌面未就绪，可重新连接或重启客户端', 'error')
    })
    client.addEventListener('securityfailure', () => {
      if (rfb === client) desktopState('桌面认证失败，请重新登录后重试', 'error')
    })
  } catch (error) {
    if (!session || epoch !== desktopEpoch) return
    desktopState('图形桌面暂时不可用，可重新连接或重启客户端', 'error')
    if (++reconnectCount <= 5) reconnectTimer = setTimeout(connectDesktop, 4000)
  }
}

async function runAction(action, body, success) {
  const cancelRecovery = action === 'network_off' && ['retrying','reconnecting'].includes(networkView().kind)
  if (!session || busyAction || (status.updating && !cancelRecovery)) return
  const networkAction = ['network_on', 'network_off'].includes(action)
  if (networkAction && networkView().blocked && !cancelRecovery) return
  if (['check_update','update','update_geo','rollback'].includes(action)) checkResult = null
  const actor = session
  busyAction = action
  statusEpoch++
  renderStatus()
  try {
    const result = await api(`/api/${action}`, { method: 'POST', body,
      timeout: networkAction ? NETWORK_TIMEOUT : action === 'check_update' ? 100000 : ACTION_TIMEOUT })
    if (session !== actor) return
    // Responses from polls issued before completion must not overwrite it.
    statusEpoch++
    if (networkAction) {
      statusFresh = typeof result.network_active === 'boolean'
      if (statusFresh) status = { ...status, ...result }
    }
    if (action === 'check_update') {
      const coreOnly = result.network_available && result.current === result.latest
      checkResult = result.client_cores ? componentSummary(result, true)
        : { label: coreOnly ? '网络组件可更新' : result.available ? `可更新至 ${result.latest}` : '已是最新稳定版',
        note: coreOnly ? `网络组件 ${result.network_current} → ${result.network_latest}。一键更新只切换网络组件，桌面保持连接。`
          : result.available ? '切换客户端时桌面和外网会短暂中断，完成后自动恢复。' : '客户端与网络组件均无需更新。' }
    } else if (action === 'import') {
      $('import-content').value = $('subscription-url').value = ''
      maskUrl()
      $('import-result').textContent = result.message || success
    }
    toast(result.message || (result.updating ? '已开始更新' : success) || '操作已返回')
    await refreshStatus().catch((error) => { if (!error.authExpired) toast('操作已返回，但当前状态暂未确认，请重新读取。', true) })
    if (session && ['restart', 'rollback'].includes(action) && $('desktop-placeholder').hidden === false) {
      reconnectCount = 0
      setTimeout(connectDesktop, 1500)
    }
  } catch (error) {
    statusEpoch++
    if (session !== actor) return
    if (['check_update','update','update_geo'].includes(action)) {
      checkResult = { label: action === 'check_update' ? '检查失败' : '请求未确认', kind: 'error', note: error.message }
    }
    if (networkAction) { statusFresh = false; renderStatus() }
    if (action === 'import') $('import-error').textContent = error.message
    toast(error.message, true)
    await refreshStatus().catch(() => {})
  } finally {
    if (session === actor || !session) { busyAction = ''; renderStatus() }
  }
}

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault()
  $('login-submit').disabled = true
  $('login-error').textContent = ''
  $('login-notice').textContent = ''
  try {
    const result = await api('/api/login', { method: 'POST', body: { password: $('password').value }, allowUnauthorized: true })
    if (!result.authenticated) throw new Error(result.error || '访问密码不正确')
    session = result
    await enterWorkspace()
  } catch (error) { $('login-error').textContent = error.message }
  finally { $('login-submit').disabled = false }
})
$('logout').addEventListener('click', async () => {
  if (busyAction) return
  try { await api('/api/logout', { method: 'POST' }) } catch (error) { toast(error.message, true) }
  showLogin()
})
$('reconnect').addEventListener('click', () => { reconnectCount = 0; connectDesktop() })
$('fullscreen').addEventListener('click', () => {
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {})
  else if ($('desktop-panel').requestFullscreen) $('desktop-panel').requestFullscreen().catch(() => toast('当前浏览器不支持全屏显示', true))
  else toast('当前浏览器不支持全屏显示', true)
})
document.addEventListener('fullscreenchange', () => {
  $('fullscreen').title = document.fullscreenElement ? '退出全屏' : '全屏'
  $('fullscreen').setAttribute('aria-label', $('fullscreen').title)
})
for (const button of document.querySelectorAll('.explain')) {
  button.addEventListener('mouseenter', () => { if (matchMedia('(hover:hover)').matches) showTip(button) })
  for (const event of ['focus', 'click']) button.addEventListener(event, () => showTip(button))
  button.addEventListener('mouseleave', () => { tipTimer = setTimeout(hideTip, 180) })
  button.addEventListener('blur', hideTip)
}
$('setting-tip').addEventListener('mouseenter', () => clearTimeout(tipTimer))
$('setting-tip').addEventListener('mouseleave', hideTip)
document.addEventListener('pointerdown', (event) => { if (!event.target.closest('.explain, .setting-tip')) hideTip() })
document.addEventListener('keydown', (event) => { if (event.key === 'Escape' && tipButton) hideTip() })
window.addEventListener('resize', positionTip)
document.addEventListener('scroll', positionTip, true)

const pasteHint = [...$('paste-status').childNodes]
let pasteNotice
function reportPaste(message, error = false) {
  clearTimeout(pasteNotice)
  $('paste-status').textContent = message
  $('paste-status').classList.toggle('error', error)
  pasteNotice = setTimeout(() => {
    $('paste-status').replaceChildren(...pasteHint)
    $('paste-status').classList.remove('error')
  }, error ? 9000 : 4000)
}

function resetPaste() {
  clearTimeout(pasteFallback)
  pasteModifiers.clear()
  $('paste-dialog').close()
  $('paste-text').value = $('paste-error').textContent = ''
}

function openPaste() {
  if (!$('paste-open').disabled && !$('paste-dialog').open) {
    $('paste-dialog').showModal()
    $('paste-text').focus()
  }
}

function textProblem(text) {
  if (!text || text.includes('\0')) return '请粘贴纯文本内容'
  if (new TextEncoder().encode(text).length > 1024 * 1024) return '文本超过 1 MiB，请分段粘贴'
  return ''
}

async function sendPaste(content) {
  clearTimeout(pasteFallback)
  const issue = textProblem(content)
  if (issue) {
    if ($('paste-dialog').open) $('paste-error').textContent = issue
    else reportPaste(issue, true)
    return
  }
  if ($('paste-send').disabled) { reportPaste('桌面尚未就绪或正在操作，请稍后再粘贴。', true); return }
  const actor = session
  const epoch = desktopEpoch
  busyAction = 'paste'
  updateControls()
  resetPaste()
  rfb?.focus()
  reportPaste('正在发送文本…')
  try {
    await api('/api/paste', { method: 'POST', body: { content } })
    if (actor === session && epoch === desktopEpoch) reportPaste('已发送粘贴，请在桌面确认。')
  } catch (error) {
    if (actor === session && epoch === desktopEpoch) reportPaste(error.message, true)
  } finally {
    if (actor === session) { busyAction = ''; updateControls() }
  }
}

// Let the browser perform its trusted paste. Do not forward V to noVNC first:
// that would paste the previous remote clipboard before the new text arrives.
$('desktop').addEventListener('keydown', (event) => {
  if (/^(Control|Meta)(Left|Right)$/.test(event.code)) pasteModifiers.add(event.code)
  if (!(event.ctrlKey || event.metaKey) || event.altKey || (event.code !== 'KeyV' && event.key.toLowerCase() !== 'v')) return
  event.stopImmediatePropagation()
  // The modifier went to the desktop before we knew this was a paste.
  // Release it before xdotool runs or the fallback dialog takes focus.
  for (const code of pasteModifiers) {
    event.target.dispatchEvent(new KeyboardEvent('keyup', { code, key: code.startsWith('Control') ? 'Control' : 'Meta',
      bubbles: true, cancelable: true }))
  }
  pasteModifiers.clear()
  if (event.repeat || $('paste-open').disabled) { event.preventDefault(); return }
  clearTimeout(pasteFallback)
  pasteFallback = setTimeout(openPaste, 500)
}, true)
$('desktop').addEventListener('keyup', (event) => pasteModifiers.delete(event.code), true)
$('desktop').addEventListener('paste', (event) => {
  event.preventDefault()
  event.stopImmediatePropagation()
  sendPaste(event.clipboardData?.getData('text/plain') || '')
}, true)
$('paste-open').addEventListener('click', openPaste)
$('paste-cancel').addEventListener('click', resetPaste)
$('paste-dialog').addEventListener('close', () => {
  $('paste-text').value = $('paste-error').textContent = ''
})
$('paste-form').addEventListener('submit', (event) => {
  event.preventDefault()
  sendPaste($('paste-text').value)
})
$('status-refresh').addEventListener('click', () => { refreshStatus().catch((error) => toast(error.message, true)) })
$('check-update').addEventListener('click', () => runAction('check_update', undefined, '已检查上游稳定版'))
$('update').addEventListener('click', () => runAction('update'))
$('update-geo').addEventListener('click', () => runAction('update_geo'))
$('cancel-recovery').addEventListener('click', () => runAction('network_off', undefined, '已取消自动恢复'))
$('network-toggle').addEventListener('click', () => {
  const view = networkView()
  if (view.blocked) return
  runAction(view.checked ? 'network_off' : 'network_on', undefined, view.checked ? '已关闭 NAS 网络接管' : '已启用 NAS 网络接管')
})
$('restart').addEventListener('click', () => runAction('restart', undefined, '客户端已重启'))
$('rollback').addEventListener('click', () => runAction('rollback', undefined, '已切回保留的上一版本'))
$('import-format').addEventListener('change', renderImport)
$('show-url').addEventListener('click', () => maskUrl($('subscription-url').type === 'text'))
$('imports').addEventListener('toggle', () => { if (!$('imports').open) maskUrl() })
document.addEventListener('visibilitychange', () => { if (document.hidden) maskUrl() })
$('subscription-url').addEventListener('paste', (event) => {
  const value = event.clipboardData?.getData('text/plain')
  if (value && /[\r\n]/.test(value.trim())) {
    event.preventDefault()
    $('subscription-url').value = ''
    $('import-error').textContent = '每次只能添加一条订阅链接'
  }
})
$('import-form').addEventListener('input', () => { $('import-error').textContent = $('import-result').textContent = '' })
$('import-form').addEventListener('submit', (event) => {
  event.preventDefault()
  $('import-error').textContent = $('import-result').textContent = ''
  const format = $('import-format').value
  const subscription = format === 'subscription'
  const content = $(subscription ? 'subscription-url' : 'import-content').value.trim()
  let message = ''
  if (subscription) {
    try {
      const url = new URL(content)
      if (!/^https?:\/\/[^/]/i.test(content) || !url.hostname || url.username || url.password || url.port === '0'
          || /[\s\\\x00-\x1f\x7f-\x9f]/u.test(content)) throw new Error()
      if (new TextEncoder().encode(content).length > 4096) message = '订阅链接超过 4096 字节'
    } catch { message = '请粘贴一条完整的 HTTP 或 HTTPS 订阅链接' }
    maskUrl()
  } else if (!content) message = '请先填写节点分享链接或 YAML 配置'
  else if (new TextEncoder().encode(content).length > 1024 * 1024) message = '导入内容超过 1 MiB'
  else if (/^\s*https?:\/\//im.test(content)) message = '请切换到「机场订阅链接」，每次添加一条'
  else if (identity?.app === 'v2rayn') {
    const badLine = content.split(/\r?\n/).findIndex((line) => line.trim() && !/^[a-z][a-z\d+.-]*:\/\//i.test(line.trim()))
    if (badLine >= 0) message = `第 ${badLine + 1} 行不是节点分享链接，请每行填写一条完整链接`
  } else if (/^[a-z][a-z\d+.-]*:\/\//i.test(content)) message = '此处需要 Clash / Mihomo YAML 配置，不能直接填写节点分享链接'
  if (message) { $('import-error').textContent = message; return }
  runAction('import', { content, format }, subscription ? '已发送，请在客户端确认订阅结果。'
    : isV2() ? '已发送至 v2rayN，请在原版窗口确认导入结果' : '配置已导入并应用')
})
$('password-form').addEventListener('submit', async (event) => {
  event.preventDefault()
  if (!session || busyAction || status.updating) return
  $('password-error').textContent = ''
  const open = Boolean(session.open_access)
  const current = $('current-password').value
  const next = $('new-password').value
  const confirmation = $('confirm-password').value
  let error = ''
  if (!open && !current) error = '请填写当前访问密码'
  else if (!next.trim() || Array.from(next).length < 4 || Array.from(next).length > 128 || new TextEncoder().encode(next).length > 512) error = '新密码需要 4–128 个字符'
  else if (/[\u0000-\u001f\u007f-\u009f]/u.test(next)) error = '新密码不能包含控制字符'
  else if (next !== confirmation) error = '两次新密码不一致'
  else if (!open && next === current) error = '新密码不能与当前密码相同'
  if (error) { $('password-error').textContent = error; return }
  const actor = session
  busyAction = 'password'
  statusEpoch++
  updateControls()
  try {
    const body = { mode: 'password', new_password: next, confirm_password: confirmation }
    if (!open) body.current_password = current
    const result = await api('/api/password', { method: 'POST', body, timeout: 30000 })
    if (session && session !== actor) return
    if (!result.ok || !result.reauthenticate) throw new Error('密码修改结果未确认，请重新登录确认')
    showLogin(open ? '访问密码已设置，请使用新密码登录。' : '访问密码已更新，请使用新密码登录。')
  } catch (cause) {
    if (session && session !== actor) return
    $('current-password').value = ''
    if (cause.uncertain) {
      try { await api('/api/logout', { method: 'POST', timeout: 3000, allowUnauthorized: true }) } catch (_) {}
      showLogin('修改请求未返回，请先用新密码尝试登录；如未生效，再使用原密码或由 NAS 管理员恢复。')
    } else if (session) { $('password-error').textContent = cause.message }
  } finally {
    if (session === actor || !session) { busyAction = ''; updateControls() }
  }
})

$('open-access').addEventListener('click', async () => {
  if (!session || session.open_access || busyAction || status.updating) return
  $('password-error').textContent = ''
  const current = $('current-password').value
  if (!current) { $('password-error').textContent = '请先填写当前访问密码'; return }
  if (!window.confirm('改为免密码后，局域网和 Tailscale 内的设备都能直接打开本应用（公网仍被拒绝；经 NAS 本机、容器或反向代理转发的访问也不被接受）。确定吗？')) return
  const actor = session
  busyAction = 'password'
  statusEpoch++
  updateControls()
  try {
    const result = await api('/api/password', { method: 'POST', body: { mode: 'open', current_password: current }, timeout: 30000 })
    if (session && session !== actor) return
    if (!result.ok || !result.open_access) throw new Error('访问设置结果未确认，请刷新页面')
    busyAction = ''
    showLogin()
    await bootstrap()
    toast('已改为免密码访问')
  } catch (cause) {
    if (session && session !== actor) return
    $('current-password').value = ''
    if (session) $('password-error').textContent = cause.message
  } finally {
    if (session === actor || !session) { busyAction = ''; updateControls() }
  }
})

bootstrap()
