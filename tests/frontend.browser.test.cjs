/* Browser-only fixtures: no NAS, upstream node, real password or remote write. */
const { test, before, after, beforeEach, afterEach } = require('node:test')
const assert = require('node:assert/strict')
const http = require('node:http')
const fs = require('node:fs/promises')
const path = require('node:path')
const { setTimeout: pause } = require('node:timers/promises')
const { chromium } = require(process.env.FNOS_PLAYWRIGHT_MODULE || 'playwright')

const root = path.resolve(__dirname, '..')
const pixel = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=', 'base64')
const rfb = `export default class RFB extends EventTarget {
  constructor(container) {
    super()
    window.desktopConnections = (window.desktopConnections || 0) + 1
    this.canvas = document.createElement('canvas')
    this.canvas.tabIndex = -1
    window.desktopKeys = []
    for (const type of ['keydown', 'keyup']) this.canvas.addEventListener(type, (e) => {
      window.desktopKeys.push(type + ':' + e.code)
      e.preventDefault()
    })
    container.append(this.canvas)
    setTimeout(() => this.dispatchEvent(new Event('connect')), 0)
  }
  focus() { this.canvas.focus() }
  disconnect() { this.canvas.remove() }
  sendCredentials() {}
}`
let server, base, browser, context, page, fixture

function json(response, value, code = 200) {
  response.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
  response.end(JSON.stringify(value))
}

function status(changes = {}) {
  return { app: fixture.app, title: fixture.app === 'v2rayn' ? 'v2rayN' : 'Clash Verge Rev', version: 'fixture',
    gui_running: true, network_active: false, network_owner: null, network_phase: 'stopped',
    network_operation: null, network_cleanup_verified: true, network_needs_recovery: false,
    network_error: null, updating: false, last_update: null, message: '', ...changes }
}

function session() {
  if (fixture.open) fixture.authenticated = true
  return { authenticated: fixture.authenticated, app: fixture.app, open_access: Boolean(fixture.open),
    title: fixture.app === 'v2rayn' ? 'v2rayN' : 'Clash Verge Rev',
    ...(fixture.authenticated ? { csrf: 'browser-fixture-csrf', vnc_password: 'fixture8' } : {}) }
}

async function body(request) {
  let text = ''
  for await (const chunk of request) text += chunk
  return text ? JSON.parse(text) : null
}

before(async () => {
  server = http.createServer(async (request, response) => {
    try {
      const url = new URL(request.url, 'http://fixture.invalid')
      if (url.pathname === '/novnc/core/rfb.js') {
        response.writeHead(200, { 'Content-Type': 'text/javascript' }); response.end(rfb); return
      }
      if (/^\/assets\/icon-(64|256)\.png$/.test(url.pathname)) {
        const size = url.pathname.includes('256') ? '256' : '64'
        const id = fixture.app === 'v2rayn' ? 'fnv2rayn' : 'fnclash'
        const image = await fs.readFile(path.join(root, 'build', id, 'app', 'ui', 'images', `icon_${size}.png`)).catch(() => pixel)
        response.writeHead(200, { 'Content-Type': 'image/png' }); response.end(image); return
      }
      const files = { '/': 'index.html', '/help': 'help.html', '/assets/app.js': 'app.js', '/assets/app.css': 'app.css' }
      if (files[url.pathname]) {
        const type = url.pathname.endsWith('.js') ? 'text/javascript' : url.pathname.endsWith('.css') ? 'text/css' : 'text/html'
        response.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-store' })
        response.end(await fs.readFile(path.join(root, 'web', files[url.pathname]))); return
      }
      if (url.pathname === '/api/session') { json(response, session(), fixture.authenticated ? 200 : 401); return }
      if (url.pathname === '/api/login') {
        const value = await body(request)
        fixture.authenticated = value?.password === fixture.password
        json(response, session(), fixture.authenticated ? 200 : 401); return
      }
      if (!fixture.authenticated) { json(response, { error: '请先登录' }, 401); return }
      if (url.pathname === '/api/status') {
        fixture.reads++
        if (fixture.onStatus && await fixture.onStatus(request, response)) return
        if (fixture.failStatus) json(response, { error: '测试：管理服务暂不可用' }, 503)
        else json(response, fixture.status)
        return
      }
      assert.equal(request.headers['x-csrf-token'], 'browser-fixture-csrf')
      const value = await body(request)
      fixture.posts.push({ action: url.pathname, value })
      if (['/api/update','/api/update_geo','/api/check_update'].includes(url.pathname) && fixture.onUpdate) {
        await fixture.onUpdate(url.pathname, response); return
      }
      if (url.pathname === '/api/password') {
        if (fixture.onPassword) { await fixture.onPassword(value, response); return }
        if (fixture.open) assert.equal(value.current_password, undefined)
        else assert.equal(value.current_password, fixture.password)
        if (value.mode === 'open') {
          fixture.open = true
          json(response, { ok: true, reauthenticate: true, open_access: true }); return
        }
        assert.equal(value.new_password, value.confirm_password)
        fixture.password = value.new_password
        fixture.open = false
        fixture.authenticated = false
        json(response, { ok: true, reauthenticate: true, open_access: false }); return
      }
      if (url.pathname === '/api/logout') { fixture.authenticated = false; json(response, { ok: true }); return }
      if (['/api/network_on', '/api/network_off'].includes(url.pathname)) {
        if (fixture.onNetwork) { await fixture.onNetwork(url.pathname, response); return }
        const active = url.pathname.endsWith('_on')
        fixture.status = status({ network_active: active, network_owner: active ? fixture.app : null,
          network_phase: active ? 'active' : 'stopped' })
        json(response, fixture.status); return
      }
      if (url.pathname === '/api/import') {
        if (value.format === 'subscription') {
          json(response, { ok: true, message: '已发送至客户端，请确认订阅结果' }); return
        }
        json(response, { ok: true, message: fixture.app === 'v2rayn'
          ? '已发送至 v2rayN，请在原版窗口确认导入结果' : '配置已导入并应用' }); return
      }
      json(response, { ok: true })
    } catch (_) { if (!response.headersSent) json(response, { error: 'Fixture request failed' }, 500); else response.end() }
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  base = `http://127.0.0.1:${server.address().port}`
  browser = await chromium.launch({ headless: true,
    ...(process.env.FNOS_BROWSER_EXECUTABLE ? { executablePath: process.env.FNOS_BROWSER_EXECUTABLE } : {}) })
})

after(async () => { await browser?.close(); server?.closeAllConnections(); await new Promise((resolve) => server.close(resolve)) })
beforeEach(async (testContext) => {
  fixture = { app: 'v2rayn', authenticated: true, password: 'fixture-current-password', posts: [], reads: 0 }
  fixture.status = status()
  const realMotion = testContext.name.startsWith('a confirmed switch')
  context = await browser.newContext({ viewport: { width: 1440, height: 1000 },
    reducedMotion: realMotion ? 'no-preference' : 'reduce' })
  page = await context.newPage()
  fixture.errors = []
  page.on('pageerror', (error) => fixture.errors.push(error.message))
  // CSS transitions use the renderer clock; this test uses real time to verify them.
  if (!realMotion) await page.clock.install()
})
afterEach(async () => { await context.close(); assert.deepEqual(fixture.errors, []) })

async function open(expected = 'off') {
  await page.goto(base)
  await page.waitForFunction((kind) => document.getElementById('network-toggle').dataset.state === kind, expected)
}

async function confirm(expected) {
  await page.waitForFunction((kind) => document.getElementById('network-toggle').dataset.state === kind, expected)
}

async function cursor() { return page.locator('#network-toggle').evaluate((node) => getComputedStyle(node).cursor) }

async function screenshot(name) {
  if (process.env.FNOS_UI_SCREENSHOTS !== '1') return
  const folder = path.join(root, 'work', 'ui-browser-fixtures')
  await fs.mkdir(folder, { recursive: true })
  await page.screenshot({ path: path.join(folder, name + '.png'), fullPage: true, animations: 'disabled' })
}

test('a failed background update reports failure even after the network message changes', async () => {
  fixture.status = status({ updating: true })
  await open()
  const label = page.locator('#update-state')
  assert.match(await label.textContent(), /正在更新/)
  fixture.status = status({ last_update: { success: false, error: '<urlopen error TLS/SSL connection has been closed (EOF)>',
    finished_at: '2026-01-01T08:30:00.000000+00:00' }, message: '本机与 Docker 网络接管已启动' })
  const refreshed = page.waitForResponse('**/api/status')
  await page.clock.fastForward(4001)
  await refreshed
  await page.waitForFunction(() => !document.getElementById('update-state').textContent.includes('正在更新'))
  assert.match(await label.textContent(), /更新失败/)
  assert.match(await page.locator('#update-note').textContent(), /TLS/)
  await page.reload()
  await confirm('off')
  assert.match(await label.textContent(), /更新失败/)
})

test('a fast no-op update is visible without seeing a busy poll or reconnecting the desktop', async () => {
  fixture.onUpdate = async (action,response) => {
    if (action === '/api/check_update') { json(response,{available:true,latest:'7.25.7'}); return }
    fixture.status = status({last_update:{success:true,result:'current',version:'7.25.6',network_version:'1.19.35'}})
    json(response,{updating:true})
  }
  await open()
  await page.locator('#check-update').click()
  await page.waitForFunction(() => document.querySelector('#update-state').textContent.includes('7.25.7'))
  await page.locator('#update').click()
  await page.waitForFunction(() => document.querySelector('#update-state').textContent.includes('已是最新'))
  await page.clock.fastForward(5000)
  assert.match(await page.locator('#update-note').textContent(), /无需重启/)
  assert.equal(await page.evaluate(() => window.desktopConnections),1)
})

test('one click covers five programs plus GeoFiles and distinguishes partial or skipped rules', async () => {
  const cores = {
    xray: {current:'26.11.9',latest:'26.12.22',available:true},
    mihomo: {current:'1.19.35',latest:'1.19.35',available:false},
    sing_box: {current:'1.14.9',latest:'1.14.11',available:true}
  }
  const completed = {previous_version:'7.25.6',version:'7.25.6',previous_network_version:'1.19.35',
    network_version:'1.19.35',client_cores:cores,geo:{total:20,changed:2},result:'updated',success:true,
    finished_at:'2026-12-24T09:00:00Z'}
  fixture.onUpdate = async (action, response) => {
    if (action === '/api/check_update') {
      json(response,{current:'7.25.6',latest:'7.25.6',network_current:'1.19.35',network_latest:'1.19.35',
        available:true,client_available:false,network_available:false,client_cores:cores})
      return
    }
    fixture.status = status({last_update:completed})
    json(response,{updating:true})
  }
  await open()
  await page.locator('#check-update').click()
  await page.waitForFunction(() => document.querySelector('#update-state').textContent === '2 项可更新')
  await page.locator('#update-details summary').click()
  assert.equal(await page.locator('#update-items dt').count(),6)
  assert.match(await page.locator('#update-items').textContent(), /一键更新时核对/)
  await page.locator('#update').click()
  await page.waitForFunction(() => document.querySelector('#update-state').textContent === '更新成功')
  assert.deepEqual(fixture.posts.map(p=>p.action),['/api/check_update','/api/update'])
  assert.match(await page.locator('#update-items').textContent(), /26\.11\.9 → 26\.12\.22/)
  assert.match(await page.locator('#update-note').textContent(), /20\/20.*2 个文件/)
  for (const [result,label] of [['partial','部分完成'],['custom_geo','规则已跳过']]) {
    fixture.status = status({last_update:{...completed,result,success:result==='custom_geo',
      geo:{error:'规则源提示',skipped:result==='custom_geo'}}})
    await page.clock.fastForward(4001)
    await page.waitForFunction((expected) => document.querySelector('#update-state').textContent === expected,label)
    assert.match(await page.locator('#update-note').textContent(), /规则源提示/)
  }
})

test('GeoFiles reports the actual file, progress and successful count without a desktop reconnect', async () => {
  fixture.onUpdate = async (action,response) => {
    fixture.status = status({updating:true,update_stage:'GeoFiles 18/20 · geosite-greatfire.srs · 重试 1/3'})
    json(response,{updating:true})
  }
  await open()
  await page.locator('#update-geo').click()
  await page.waitForFunction(() => document.querySelector('#update-note').textContent.includes('18/20'))
  assert.match(await page.locator('#update-note').textContent(), /geosite-greatfire.srs/)
  assert.equal(await page.locator('#update').isDisabled(),true)
  assert.equal(fixture.posts[0].action,'/api/update_geo')
  fixture.status = status({last_update:{success:true,result:'geo_updated',kind:'geo',total:20,changed:2}})
  await page.clock.fastForward(4001)
  await page.waitForFunction(() => document.querySelector('#update-state').textContent.includes('更新成功'))
  assert.match(await page.locator('#update-note').textContent(), /20.*2/)
  assert.equal(await page.evaluate(() => window.desktopConnections),1)
  fixture.app='clash'; fixture.status=status()
  await page.reload()
  await confirm('off')
  assert.equal(await page.locator('#update-geo').isVisible(),false)
})

test('a transient SOCKS loss and verified direct fallback show distinct cancellable states', async () => {
  fixture.status = status({network_owner:'v2rayn',network_phase:'reconnecting',network_cleanup_verified:false})
  await open('reconnecting')
  assert.match(await page.locator('#network-note').textContent(),/保留/)
  fixture.status = status({network_phase:'retrying',network_cleanup_verified:true})
  await page.clock.fastForward(4001)
  await confirm('retrying')
  assert.match(await page.locator('#network-note').textContent(),/直连/)
  await page.locator('#cancel-recovery').click()
  await confirm('off')
  assert.deepEqual(fixture.posts.map(p => p.action),['/api/network_off'])
})

test('network-only success and rollback label the actual component and do not reuse a stale result', async () => {
  fixture.status = status({last_update:{success:true,result:'network_updated',version:'7.25.6',
    previous_network_version:'1.19.34',network_version:'1.19.35',finished_at:'2026-01-01T00:00:00Z'}})
  await open()
  assert.match(await page.locator('#update-state').textContent(), /更新成功/)
  assert.match(await page.locator('#update-note').textContent(), /1\.19\.34.*1\.19\.35/)
  fixture.status = status({last_update:{success:false,result:'rolled_back',error:'新版本启动失败，已恢复原版本',
    finished_at:'2026-01-02T00:00:00Z'}})
  await page.clock.fastForward(4001)
  await page.waitForFunction(() => document.querySelector('#update-state').textContent.includes('已回滚'))
  assert.match(await page.locator('#update-note').textContent(), /已恢复原版本/)
})

test('a confirmed switch is operable in both directions and supports keyboard input', async () => {
  await open()
  assert.equal(await page.locator('#network-toggle').getAttribute('aria-checked'), 'false')
  await page.locator('#network-toggle').click()
  await confirm('on')
  assert.equal(await page.locator('#network-toggle').getAttribute('aria-checked'), 'true')
  assert.equal(await page.locator('#network-toggle').isEnabled(), true)
  assert.equal(await page.locator('#network-toggle').getAttribute('aria-busy'), 'false')
  assert.equal(await cursor(), 'pointer')
  await page.waitForFunction(() => getComputedStyle(document.querySelector('.switch-track')).backgroundColor === 'rgb(40, 88, 216)'
    && new DOMMatrix(getComputedStyle(document.querySelector('.switch-thumb')).transform).m41 === 26)
  assert.equal(await page.locator('.switch-track').evaluate((node) => getComputedStyle(node).backgroundColor), 'rgb(40, 88, 216)')
  assert.equal(await page.locator('.switch-thumb').evaluate((node) => new DOMMatrix(getComputedStyle(node).transform).m41), 26)
  assert.match(await page.locator('#network-chip').innerText(), /已接管/)
  await screenshot('v2rayn-confirmed-switch-fixture')
  await page.locator('#network-toggle').focus()
  await page.keyboard.press('Space')
  await confirm('off')
  await page.waitForFunction(() => getComputedStyle(document.querySelector('.switch-track')).backgroundColor === 'rgb(196, 205, 216)'
    && new DOMMatrix(getComputedStyle(document.querySelector('.switch-thumb')).transform).m41 === 0)
  assert.equal(await page.locator('.switch-track').evaluate((node) => getComputedStyle(node).backgroundColor), 'rgb(196, 205, 216)')
  assert.equal(await page.locator('.switch-thumb').evaluate((node) => new DOMMatrix(getComputedStyle(node).transform).m41), 0)
  assert.deepEqual(fixture.posts.map((p) => p.action), ['/api/network_on', '/api/network_off'])
})

test('pending activation is explicit, blocks duplicates and never flips optimistically', async () => {
  let finish
  fixture.onNetwork = async (_action, response) => {
    fixture.status = status({ network_phase: 'starting', network_operation: 'starting', network_owner: fixture.app })
    await new Promise((resolve) => { finish = resolve })
    fixture.status = status({ network_active: true, network_phase: 'active', network_owner: fixture.app })
    json(response, fixture.status)
  }
  await open()
  await page.locator('#network-toggle').click()
  await confirm('pending')
  assert.equal(await page.locator('#network-toggle').getAttribute('aria-checked'), 'false')
  assert.equal(await page.locator('#network-toggle').getAttribute('aria-busy'), 'true')
  assert.equal(await page.locator('#network-toggle').isDisabled(), true)
  await page.locator('#network-toggle').dispatchEvent('click')
  assert.equal(fixture.posts.length, 1)
  finish()
  await confirm('on')
  assert.equal(await cursor(), 'pointer')
})

test('a delayed poll from before mutation cannot overwrite the confirmed new state', async () => {
  let held, release
  await open()
  const received = new Promise((resolve) => { held = resolve })
  fixture.onStatus = async (_request, response) => {
    fixture.onStatus = null
    const old = { ...fixture.status }
    held()
    await new Promise((resolve) => { release = resolve })
    json(response, old)
    return true
  }
  await page.clock.fastForward(4001)
  await received
  await page.locator('#network-toggle').click()
  await confirm('on')
  release()
  await pause(100)
  assert.equal(await page.locator('#network-toggle').getAttribute('data-state'), 'on')
  assert.equal(await page.locator('#network-toggle').getAttribute('aria-checked'), 'true')
})

test('failed activation returns to the backend-confirmed stopped state', async () => {
  fixture.onNetwork = async (_action, response) => {
    fixture.status = status({ network_phase: 'error', network_error: '测试节点未就绪，已恢复直连' })
    json(response, { error: '测试启用失败，已恢复直连' }, 409)
  }
  await open()
  await page.locator('#network-toggle').click()
  await page.waitForFunction(() => document.getElementById('toast').textContent.includes('测试启用失败'))
  await confirm('off')
  assert.equal(await page.locator('#network-toggle').isEnabled(), true)
  assert.equal(await cursor(), 'pointer')
  assert.match(await page.locator('#network-note').innerText(), /已恢复直连/)
})

test('a timed-out request uses fresh backend state, not an assumed failure', async () => {
  fixture.onNetwork = async () => {
    fixture.status = status({ network_active: true, network_owner: fixture.app, network_phase: 'active' })
    await new Promise(() => {})
  }
  await open()
  await page.locator('#network-toggle').click()
  await page.waitForFunction(() => document.getElementById('network-toggle').getAttribute('aria-busy') === 'true')
  await page.clock.fastForward(91000)
  await confirm('on')
  assert.equal(fixture.posts.length, 1)
  assert.equal(await cursor(), 'pointer')
})

test('unreachable status stays unknown, then read-only reconciliation restores the real state', async () => {
  fixture.onNetwork = async () => {
    fixture.failStatus = true
    fixture.status = status({ network_active: true, network_owner: fixture.app, network_phase: 'active' })
    await new Promise(() => {})
  }
  await open()
  await page.locator('#network-toggle').click()
  await page.clock.fastForward(91000)
  await confirm('unknown')
  assert.equal(await page.locator('#network-toggle').isDisabled(), true)
  assert.equal(await page.locator('#network-state').innerText(), '状态待确认')
  assert.notEqual(await cursor(), 'wait')
  fixture.failStatus = false
  await page.locator('#status-refresh').click()
  await confirm('on')
  assert.equal(fixture.posts.length, 1)
})

test('other-owner and incomplete recovery states cannot be presented as ordinary off', async () => {
  fixture.status = status({ network_owner: 'clash', network_phase: 'active' })
  await open('other')
  assert.equal(await page.locator('#network-toggle').isDisabled(), true)
  assert.match(await page.locator('#network-note').innerText(), /Clash Verge Rev/)
  assert.equal(fixture.posts.length, 0)
  fixture.status = status({ network_owner: fixture.app, network_phase: 'error', network_needs_recovery: true, network_cleanup_verified: false })
  await page.clock.fastForward(4001)
  await confirm('recovery')
  assert.equal(await page.locator('#network-state').innerText(), '待恢复')
  fixture.status = status()
  await page.locator('#status-refresh').click()
  await confirm('off')
})

test('reload reads an already-active backend and native icons are local images', async () => {
  fixture.status = status({ network_active: true, network_owner: fixture.app, network_phase: 'active' })
  await open('on')
  await page.reload()
  await confirm('on')
  assert.equal(await page.locator('.brand .app-mark').evaluate((node) => node.tagName), 'IMG')
  assert.equal(await page.locator('.brand .app-mark').evaluate((node) => node.naturalWidth > 0), true)
  assert.equal(await page.locator('link[rel=icon]').getAttribute('href'), '/assets/icon-64.png')
})

test('a delayed unauthorized poll from the old session cannot log out a new login', async () => {
  let held, release
  await open()
  const received = new Promise((resolve) => { held = resolve })
  fixture.onStatus = async (_request, response) => {
    fixture.onStatus = null
    held()
    await new Promise((resolve) => { release = resolve })
    json(response, { error: '旧会话已失效' }, 401)
    return true
  }
  await page.clock.fastForward(4001)
  await received
  await page.locator('#logout').click()
  await page.waitForFunction(() => !document.getElementById('login').hidden)
  await page.locator('#password').fill(fixture.password)
  await page.locator('#login-submit').click()
  await confirm('off')
  release()
  await pause(100)
  assert.equal(await page.locator('#workspace').isVisible(), true)
  assert.equal(await page.locator('#network-toggle').isEnabled(), true)
})

test('v2rayN accepts generic share links and does not claim confirmed native import', async () => {
  await open()
  assert.equal(await page.locator('#import-format option').count(), 2)
  await page.selectOption('#import-format', 'share-links')
  assert.equal(await page.locator('#import-format').inputValue(), 'share-links')
  assert.match(await page.locator('#import-format').innerText(), /节点分享链接/)
  await page.locator('#import-content').fill('vmess://fixture-example\nvless://fixture-example')
  await page.locator('#import-submit').click()
  await page.waitForFunction(() => document.getElementById('toast').textContent.includes('请在原版窗口确认'))
  assert.equal(fixture.posts.at(-1).value.format, 'share-links')
  await page.locator('#import-content').fill('proxies: []')
  await page.locator('#import-submit').click()
  assert.match(await page.locator('#import-error').innerText(), /第 1 行/)
  assert.equal(fixture.posts.length, 1)
})

test('Clash exposes YAML and subscription, rejects an obvious share URI before sending', async () => {
  fixture.app = 'clash'; fixture.status = status()
  await open()
  assert.equal(await page.locator('#import-format option').count(), 2)
  await page.selectOption('#import-format', 'clash')
  assert.equal(await page.locator('#import-format').inputValue(), 'clash')
  await page.locator('#import-content').fill('vmess://fixture-example')
  await page.locator('#import-submit').click()
  assert.match(await page.locator('#import-error').innerText(), /YAML/)
  assert.equal(fixture.posts.length, 0)
  await page.locator('#import-content').fill('proxies: []\nrules: [MATCH,DIRECT]')
  await page.locator('#import-submit').click()
  await page.waitForFunction(() => document.getElementById('toast').textContent.includes('导入并应用'))
  assert.equal(fixture.posts.at(-1).value.format, 'clash')
})

for (const app of ['v2rayn', 'clash']) {
  test(app + ' sends one masked subscription and shows the correct network advice', async () => {
    fixture.app = app
    fixture.status = status({version: app === 'v2rayn' ? '7.25.6' : '2.5.10', network_version: '1.19.34'})
    await open()
    assert.equal(await page.inputValue('#import-format'), 'subscription')
    assert.equal(await page.getAttribute('#subscription-url','type'), 'password')
    assert.match(await page.innerText('#proxy-advice'), app === 'v2rayn' ? /不改变/ : /关闭/)
    assert.match(await page.innerText('#routing-advice'), app === 'v2rayn' ? /V4/ : /Rule/)
    await page.locator('[data-tip=proxy]').hover()
    assert.match(await page.innerText('#setting-tip'), app === 'v2rayn' ? /清除系统代理/ : /Clash/)
    await page.keyboard.press('Escape')
    assert.ok(await page.isHidden('#setting-tip'))
    await page.focus('[data-tip=routing]')
    assert.match(await page.innerText('#setting-tip'), app === 'v2rayn' ? /全局代理/ : /GLOBAL/)
    await page.keyboard.press('Escape')
    await page.mouse.move(10,10)
    await page.focus('#subscription-url')
    await screenshot(app + '-subscription')
    if (process.env.FNOS_UI_SCREENSHOTS === '1') {
      await page.locator('#subscription-url').blur()
      await page.locator('.management').screenshot({path:path.join(root,'work','ui-browser-fixtures',app+'-panel.png')})
    }
    for (const invalid of ['vmess://example', 'https://', 'http://a b', 'https://a.invalid:90000']) {
      await page.fill('#subscription-url', invalid)
      await page.click('#import-submit')
      assert.match(await page.innerText('#import-error'), /HTTP/)
    }
    assert.equal(fixture.posts.length,0)
    const value = 'https://example.invalid/source?a=1%2B&b=2+3'
    await page.fill('#subscription-url',value)
    await page.click('#show-url')
    assert.equal(await page.getAttribute('#subscription-url','type'), 'text')
    await page.click('#import-submit')
    await page.waitForFunction(() => document.getElementById('import-result').textContent.includes('已发送'))
    assert.equal(await page.inputValue('#subscription-url'), '')
    assert.equal(await page.getAttribute('#subscription-url','type'), 'password')
    assert.deepEqual(fixture.posts,[{action:'/api/import', value:{format:'subscription',content:value}}])
    assert.equal((await page.innerText('body')).includes(value),false)
  })

  test(app + ' intercepts paste only inside the connected desktop, without forwarding stale Ctrl+V', async () => {
    fixture.app = app; fixture.status = status()
    await open()
    await page.waitForFunction(() => !document.getElementById('paste-open').disabled)
    await page.focus('#desktop canvas')
    await page.keyboard.down('Control')
    const sample = '  桌面粘贴\n第二行  '
    await page.evaluate((text) => {
      const target = document.activeElement
      target.dispatchEvent(new KeyboardEvent('keydown', { key:'v',code:'KeyV',ctrlKey:true,bubbles:true,cancelable:true }))
      const data = new DataTransfer()
      data.setData('text/plain', text)
      target.dispatchEvent(new ClipboardEvent('paste', {clipboardData:data, bubbles:true, cancelable:true}))
    }, sample)
    await page.keyboard.up('Control')
    await page.waitForFunction(() => document.getElementById('paste-status').textContent.includes('已发送'))
    const keys = await page.evaluate(() => window.desktopKeys)
    assert.deepEqual(keys.slice(0,2),['keydown:ControlLeft','keyup:ControlLeft'])
    assert.ok(!keys.includes('keydown:KeyV'))
    assert.deepEqual(fixture.posts,[{action:'/api/paste',value:{content:sample}}])
    await page.locator('#subscription-url').evaluate((field) => {
      const data = new DataTransfer()
      data.setData('text/plain', 'https://a.invalid\nhttps://b.invalid')
      field.dispatchEvent(new ClipboardEvent('paste',{clipboardData:data,bubbles:true,cancelable:true}))
    })
    assert.match(await page.innerText('#import-error'),/一条/)
    assert.equal(fixture.posts.length,1)
    await page.click('#paste-open')
    await page.fill('#paste-text', '手动粘贴')
    await page.click('#paste-send')
    await page.waitForFunction(() => document.getElementById('paste-status').textContent.includes('已发送'))
    assert.equal(await page.inputValue('#paste-text'),'')
    assert.equal(await page.evaluate(() => document.activeElement.tagName),'CANVAS')
    assert.deepEqual(fixture.posts.at(-1),{action:'/api/paste',value:{content:'手动粘贴'}})
  })
}

test('Chrome routes a real Ctrl+V on the canvas to the paste handler exactly once', async () => {
  await open()
  await page.waitForFunction(() => !document.getElementById('paste-open').disabled)
  await page.focus('#desktop canvas')
  // Substitute fixture text before app handlers run. Never inspect host clipboard data.
  await page.evaluate(() => {
    window.addEventListener('paste', event => {
      const data = new DataTransfer()
      data.setData('text/plain', '本地测试')
      Object.defineProperty(event, 'clipboardData', {value:data})
    }, {capture:true, once:true})
  })
  await page.keyboard.press('Control+v')
  await page.waitForFunction(() => document.getElementById('paste-status').textContent.includes('已发送'), null, {timeout:2500})
  assert.deepEqual(fixture.posts,[{action:'/api/paste',value:{content:'本地测试'}}])
})

test('missing paste event offers manual entry, rejects oversized text and clears on cancel', async () => {
  await open()
  await page.waitForFunction(() => !document.getElementById('paste-open').disabled)
  await page.locator('#desktop canvas').dispatchEvent('keydown',{key:'v',code:'KeyV',metaKey:true})
  await page.clock.runFor(550)
  assert.ok(await page.isVisible('#paste-dialog'))
  await page.locator('#paste-text').evaluate((field) => { field.value = '字'.repeat(350000) })
  await page.click('#paste-send')
  assert.match(await page.innerText('#paste-error'),/1 MiB/)
  await page.click('#paste-cancel')
  assert.equal(await page.inputValue('#paste-text'),'')
  assert.equal(fixture.posts.length,0)
})

test('mobile and tablet hints stay in view, expanded sections do not overflow', async () => {
  fixture.app = 'clash'; fixture.status = status({version:'2.5.10'})
  await open()
  for (const width of [320, 390, 768, 1024, 1366]) {
    await page.setViewportSize({width,height:768})
    await page.click('[data-tip=tun]')
    const tip = await page.locator('#setting-tip').boundingBox()
    assert.ok(tip && tip.x >= 0 && tip.x + tip.width <= width && tip.y >= 0 && tip.y + tip.height <= 768, JSON.stringify({width,tip}))
    await page.keyboard.press('Escape')
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
    assert.equal(await page.locator('.management').evaluate(el => el.scrollWidth <= el.clientWidth),true)
  }
})

test('touch users can open explanations and use manual paste in the fullscreen desktop', async () => {
  const touch = await browser.newContext({ viewport:{width:390,height:844},hasTouch:true,isMobile:true })
  try {
    const phone = await touch.newPage()
    await phone.goto(base)
    await phone.waitForFunction(() => !document.getElementById('paste-open').disabled)
    assert.ok(await phone.isVisible('.touch-hint'))
    await phone.tap('[data-tip=proxy]')
    assert.ok(await phone.isVisible('#setting-tip'))
    await phone.tap('#subscription-url')
    assert.ok(await phone.isHidden('#setting-tip'))
    await phone.tap('#fullscreen')
    await phone.waitForFunction(() => document.fullscreenElement?.id === 'desktop-panel',null,{timeout:3000})
    await phone.tap('#paste-open')
    await phone.fill('#paste-text','触屏测试')
    await phone.tap('#paste-send')
    await phone.waitForFunction(() => document.getElementById('paste-status').textContent.includes('已发送'))
    assert.deepEqual(fixture.posts,[{action:'/api/paste',value:{content:'触屏测试'}}])
    await phone.tap('#fullscreen')
    await phone.waitForFunction(() => !document.fullscreenElement)
  } finally { await touch.close() }
})

test('password validation preserves spaces and successful change clears fields and returns to login', async () => {
  await open()
  await page.locator('#access-settings summary').click()
  await page.locator('#current-password').fill(fixture.password)
  await page.locator('#new-password').fill('abc')
  await page.locator('#confirm-password').fill('abc')
  await page.locator('#password-submit').click()
  assert.match(await page.locator('#password-error').innerText(), /4–128/)
  assert.equal(fixture.posts.length, 0)
  const next = '  测试用的新访问密码 2026  '
  await page.locator('#new-password').fill(next)
  await page.locator('#confirm-password').fill(next + 'different')
  await page.locator('#password-submit').click()
  assert.match(await page.locator('#password-error').innerText(), /不一致/)
  await page.locator('#confirm-password').fill(next)
  await page.locator('#password-submit').click()
  await page.waitForFunction(() => !document.getElementById('login').hidden && document.getElementById('login-notice').textContent.includes('已更新'))
  assert.equal(fixture.password, next)
  assert.equal(await page.locator('#current-password').inputValue(), '')
  assert.equal(await page.locator('#new-password').inputValue(), '')
  assert.equal(await page.locator('#confirm-password').inputValue(), '')
  assert.equal((await page.locator('body').innerText()).includes(next), false)
  await page.locator('#password').fill(next)
  await page.locator('#login-submit').click()
  await confirm('off')
})

test('open access enters directly, hides login controls and can set a short password', async () => {
  fixture.open = true
  await open()
  assert.equal(await page.locator('#login').isHidden(), true)
  assert.equal(await page.locator('#logout').isHidden(), true)
  await page.locator('#access-settings summary').click()
  assert.match(await page.locator('#access-note').innerText(), /免密码/)
  assert.equal(await page.locator('#current-password-field').isHidden(), true)
  assert.equal(await page.locator('#open-access').isHidden(), true)
  assert.equal(await page.locator('#password-submit').innerText(), '设置访问密码')
  await screenshot('open-access-settings')
  await page.locator('#new-password').fill('1234')
  await page.locator('#confirm-password').fill('1234')
  await page.locator('#password-submit').click()
  await page.waitForFunction(() => !document.getElementById('login').hidden && document.getElementById('login-notice').textContent.includes('已设置'))
  assert.equal(fixture.password, '1234')
  assert.deepEqual(Object.keys(fixture.posts.at(-1).value).sort(), ['confirm_password', 'mode', 'new_password'])
  await page.locator('#password').fill('1234')
  await page.locator('#login-submit').click()
  await confirm('off')
  await page.waitForFunction(() => !document.getElementById('logout').hidden)
})

test('a password app switches to open access after confirmation and re-enters without login', async () => {
  await open()
  await page.locator('#access-settings summary').click()
  assert.match(await page.locator('#access-note').innerText(), /需要访问密码/)
  await screenshot('password-access-settings')
  await page.locator('#open-access').click()
  assert.match(await page.locator('#password-error').innerText(), /当前访问密码/)
  assert.equal(fixture.posts.length, 0)
  page.once('dialog', (dialog) => dialog.accept())
  await page.locator('#current-password').fill(fixture.password)
  await page.locator('#open-access').click()
  await page.waitForFunction(() => document.getElementById('toast').textContent.includes('免密码'))
  assert.equal(fixture.posts.at(-1).value.mode, 'open')
  assert.equal(await page.locator('#workspace').isHidden(), false)
  assert.equal(await page.locator('#logout').isHidden(), true)
})

test('an expired session in open access is renewed without showing the login form', async () => {
  fixture.open = true
  await open()
  fixture.expireOnce = true
  fixture.onStatus = async (request, response) => {
    if (fixture.expireOnce) { fixture.expireOnce = false; json(response, { error: '请先登录' }, 401); return true }
    return false
  }
  await page.clock.runFor(4100)
  await page.waitForFunction(() => !document.getElementById('workspace').hidden && document.getElementById('login').hidden)
})

test('mobile controls and offline mode/password help remain readable without horizontal overflow', async () => {
  await page.setViewportSize({ width: 390, height: 844 })
  await open()
  assert.equal(await page.locator('.brand .app-mark').isVisible(), true)
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
  const size = await page.locator('#network-toggle').boundingBox()
  assert.ok(size.width >= 44 && size.height >= 44)
  await screenshot('mobile-controls-fixture')
  await page.goto(base + '/help')
  assert.match(await page.locator('body').innerText(), /V4 是路由规则版本/)
  assert.match(await page.locator('#access').innerText(), /应用设置/)
  assert.match(await page.locator('#access').innerText(), /免密码/)
  assert.match(await page.locator('#access').innerText(), /reset_portal_password.py/)
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
})
