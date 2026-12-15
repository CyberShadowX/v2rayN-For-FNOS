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

function setIdentity(value) {
  if (!['v2rayn', 'clash'].includes(value?.app)) return
  identity = { app: value.app, title: value.title || (value.app === 'v2rayn' ? 'v2rayN' : 'Clash Verge Rev') }
  document.title = identity.title
  document.querySelectorAll('[data-app-title]').forEach((node) => { node.textContent = identity.title })
  const v2rayn = identity.app === 'v2rayn'
  $('update-geo').hidden = !v2rayn
  const option = document.createElement('option')
  option.value = v2rayn ? 'share-links' : 'clash'
  option.textContent = v2rayn ? '节点分享链接（每行一条）' : 'Clash / Mihomo YAML'
  $('import-format').replaceChildren(option)
  $('import-format-note').textContent = v2rayn
    ? '支持 VMess、VLESS、Trojan、Shadowsocks 等客户端可识别的分享链接；具体以原版客户端为准。'
    : '导入含 proxies 列表的 Clash / Mihomo 配置，可包含内核支持的多种节点协议。'
  $('import-content').placeholder = v2rayn ? '在此粘贴节点分享链接，每行一条' : '在此粘贴 Clash / Mihomo YAML 配置'
  $('import-submit').textContent = v2rayn ? '发送至客户端' : '导入并应用'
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
    hint: lastChecked ? '本应用正在接管 NAS 与 Docker' : '点击右侧开关启用接管', checked: lastChecked,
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

function updateSummary(last) {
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
    ? '一键更新只下载有变化的组件。规则文件可单独更新，无需重启桌面。'
    : '仅下载有变化的组件，保留节点与设置。' }
  let showTime = false
  if (!statusFresh) summary = { label: '状态待确认', kind: 'warn', note: '正在读取实际更新结果。' }
  else if (status.updating) summary = { label: '正在更新…', kind: 'warn', note: status.update_stage || '正在检查版本，请稍候。' }
  else if (busyAction === 'check_update') summary = { label: '正在检查…', note: '正在读取官方稳定版信息。' }
  else if (checkResult) summary = checkResult
  else if (last && typeof last === 'object') {
    summary = updateSummary(last)
    showTime = Boolean(last.finished_at)
  }
  $('update-state').textContent = summary.label
  $('update-state').className = 'state-label ' + (summary.kind || (showTime ? 'active' : ''))
  $('update-note').textContent = summary.note
  $('update-note').classList.toggle('error', summary.kind === 'error')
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
      checkResult = { label: coreOnly ? '网络组件可更新' : result.available ? `可更新至 ${result.latest}` : '已是最新稳定版',
        note: coreOnly ? `网络组件 ${result.network_current} → ${result.network_latest}。一键更新只切换网络组件，桌面保持连接。`
          : result.available ? '切换客户端时桌面和外网会短暂中断，完成后自动恢复。' : '客户端与网络组件均无需更新。' }
    } else if (action === 'import') { $('import-content').value = '' }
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
  else $('desktop').requestFullscreen().catch(() => toast('当前浏览器不支持全屏显示', true))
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
$('import-form').addEventListener('submit', (event) => {
  event.preventDefault()
  $('import-error').textContent = ''
  const content = $('import-content').value.trim()
  let message = ''
  if (!content) message = '请先填写节点分享链接或 YAML 配置'
  else if (new TextEncoder().encode(content).length > 1024 * 1024) message = '导入内容超过 1 MiB'
  else if (identity?.app === 'v2rayn') {
    const badLine = content.split(/\r?\n/).findIndex((line) => line.trim() && !/^[a-z][a-z\d+.-]*:\/\//i.test(line.trim()))
    if (badLine >= 0) message = `第 ${badLine + 1} 行不是节点分享链接，请每行填写一条完整链接`
  } else if (/^[a-z][a-z\d+.-]*:\/\//i.test(content)) message = '此处需要 Clash / Mihomo YAML 配置，不能直接填写节点分享链接'
  if (message) { $('import-error').textContent = message; return }
  runAction('import', { content, format: identity?.app === 'v2rayn' ? 'share-links' : 'clash' },
    identity?.app === 'v2rayn' ? '已发送至 v2rayN，请在原版窗口确认导入结果' : '配置已导入并应用')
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
