/**
 * 1105 滑块本地验证页：完全复刻 App 的做法——页面用官方 1030 资源，SDK 通过 JSB 桥
 * 把 /captcha/* 交给「原生」发（由本机 Node 转发），而不是在浏览器里直接 XHR。
 * 网页 XHR 形态与 App 通道参数矛盾是此前恒 5014 的根因。
 */
import { readFileSync } from 'node:fs'
import * as http from 'node:http'
import * as os from 'node:os'
import { join } from 'node:path'
import { createLog } from '../session/log.js'
import { assetDir } from '../asset.js'
import { solve } from './auto.js'
import type { GetRes, Net } from './auto.js'
import type { Auth } from './auth.js'
import type { Challenge } from './captcha.js'
import type { Dev, Ids } from './types.js'
import { request, type Res } from './http.js'
import { soSign } from './so/index.js'
import { ua } from './conf.js'

const log = createLog({ tag: 'slide' })

/** 只放行抖音自家的验证域，避免本地服务被当成任意代理 */
const PROXY_ALLOW = /(^|\.)(zijieapi\.com|bytedance\.com|snssdk\.com|amemv\.com)$/i

/** 真机 /captcha/* 的接入点由决策的 server_sdk_env.idc 决定（HAR 实测 verify-lf）；写死会与设备区域不符 */
function appHost (challenge: Challenge): string {
  const env = challenge.decision.server_sdk_env
  const raw = typeof env === 'string' ? env : JSON.stringify(env ?? {})
  try {
    const idc = (JSON.parse(raw) as { idc?: string }).idc
    if (idc) return `https://verify-${idc}.zijieapi.com`
  } catch {
    // 决策里没有合法 JSON 时退回 HAR 实测的接入点
  }
  return 'https://verify-lf.zijieapi.com'
}

const PAGE_HOST = 'https://verify.zijieapi.com'
/** HAR 里 /captcha/* 只带这一个 cookie；串入 passport 会话会暴露「同一 did 既像浏览器又持有 App 会话」 */
const CAPTCHA_COOKIE = 'ticket_guard_has_set_public_key=1'

/**
 * 验证页必须用 1.0.0.1030 那份资源：1007 的网页 SDK 产出的验证体，服务端一律判 5014；
 * 换成原生 App 内置的 1030 页面（同一份 captcha.js + index.wasm）后同一决策可通过。
 */
const RMC = 'captcha.1.0.0.1030.html'
const SDK = 'captcha.1.0.0.1030.js'
const WASM = 'index.wasm'
/** 资源缺失时留空，让上层跳过滑块而不是起一个必然失败的页 */
const RMC_DIR = (() => {
  try {
    return assetDir(RMC)
  } catch {
    return ''
  }
})()

/**
 * App 的 JSB 桥：SDK 看到 window.JS2NativeBridge 存在就把 call 交给它，
 * 因此这里直接接管，不再走 bytedance:// 的 iframe 协议（浏览器里那条路必失败）。
 * 返回的 data 必须是原生回调的 __params.data，SDK 内部按普通响应对象消费。
 */
const PAGE_BRIDGE = `(function () {
  var s = window.__slide = window.__slide || { get: null, verify: '', result: null };
  function path(u) { try { return new URL(u, location.href).pathname } catch (e) { return '' } }
  function post(func, params, cb) {
    var body = JSON.stringify({ func: func, params: params || {} });
    fetch('/jsb', { method: 'POST', headers: { 'content-type': 'application/json' }, body: body })
      .then(function (r) { return r.text() })
      .then(function (t) {
        var d = {};
        try { d = JSON.parse(t) } catch (e) { d = { content: t } }
        var p = path((params || {}).url || '');
        if (/\\/captcha\\/get$/.test(p)) s.get = d;
        if (/\\/captcha\\/verify$/.test(p)) s.verify = t;
        if (String(func || '').indexOf('verifyResult') >= 0) s.result = params;
        if (cb) cb(d);
      })
      .catch(function () { if (cb) cb({}) });
  }
  window.JS2NativeBridge = {
    call: function (func, params, cb) { post(func, params, cb) },
    on: function () { return true },
    off: function () { return true },
    trigger: function () { return true }
  };
  window.Native2JSBridge = {
    _fetchQueue: function () { return '[]' },
    _handleMessageFromApp: function () { return '{}' }
  };
})();`

export interface SlideOpts {
  /** 监听端口，默认 8787 */
  port?: number
  /** 等待拖动的最长时间，默认 5 分钟 */
  timeoutMs?: number
  /** 页面地址回调（默认只打印到日志）；需自定义二维码时可在这里处理 */
  onUrl?: (url: string) => void | Promise<void>
}

export interface SlideInput extends SlideOpts {
  challenge: Challenge
  dev: Dev
  ids: Ids
  auth: Auth
  /** 本次验证所属登录事件；真机 native SDK 会把它写进 verify_data */
  event?: string
}

/** 一次验证的结果：ok 通过；fail 拖错；cool 5014；timeout 用户没拖；closed 被关闭 */
export type Result = 'ok' | 'fail' | 'cool' | 'timeout' | 'closed'

export interface Slide {
  /** 手机扫码/输入打开的地址 */
  readonly url: string
  readonly port: number
  /** 已转发请求，便于排查 */
  readonly hits: string[]
  /** 通过为 true；失败/超时/关闭为 false */
  wait(): Promise<boolean>
  /** 结束原因：失败后上层要据此决定是否重新向服务端取决策 */
  result(): Result
  close(): void
}

const esc = (v: unknown): string => JSON.stringify(v).replace(/</g, '\\u003c')

/**
 * 页面 query 抄自 App 抓到的 TuringVerifyWebView.loadUrl（hook_captcha3.out 第 50 行）。
 * use_jsb_request/use_native_report 必须为 1：App 就是靠 JSB 把请求交给原生，
 * 关掉它 SDK 会用页面 XHR，环境与 App 通道矛盾。
 * 整包决策内联进 HTML，而不是塞地址栏：有几 KB，二维码扫不动；页面只在加载时解析一次。
 */
function pageQuery (dev: Dev, ids: Ids, challenge: Challenge): Record<string, string> {
  return {
    verify_host: 'https://verify.zijieapi.com/',
    aid: String(dev.aid),
    lang: 'zh',
    app_name: dev.appName,
    locale: 'zh_CN',
    ch: dev.channel,
    channel: dev.channel,
    app_key: '',
    iid: ids.iid,
    vc: dev.versionName,
    app_verison: dev.versionName,
    did: ids.device_id,
    region: 'cn',
    use_native_report: '1',
    use_jsb_request: '1',
    verify_cancellable: '0',
    orientation: '0',
    resolution: '1272*2800',
    sdk_version: '4.2.1.cn',
    os_version: dev.osVersion,
    device_brand: dev.deviceBrand,
    device_model: dev.deviceType,
    os_name: dev.os,
    version_code: String(dev.manifestVersionCode),
    version_name: dev.versionName,
    device_type: dev.deviceType,
    device_platform: dev.devicePlatform,
    os_type: '0',
    use_dialog_size_v2: '1',
    verify_data: JSON.stringify(challenge.decision),
  }
}

/** 页面 queryObj 内联进 HTML；桥脚本必须排在 SDK 之前，否则 SDK 已按无桥分支初始化 */
function markup (dev: Dev, ids: Ids, challenge: Challenge): string {
  const q = pageQuery(dev, ids, challenge)
  return readFileSync(join(RMC_DIR, RMC), 'utf8')
    .replace('var queryObj = parseURL(window.location.search.slice(1));', () => `var queryObj = ${esc(q)};`)
    .replace('<script onload="scriptOnload(this)"', () => `<script>${PAGE_BRIDGE}</script>\n<script onload="scriptOnload(this)"`)
    .replace(/src="https:\/\/lf-rc1[^"]*\/captcha\.js"/, () => 'src="/captcha-sdk.js"')
}

function readBody (req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks)))
    req.on('error', reject)
  })
}

function lanIp (): string {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const item of list ?? []) {
      if (item.family === 'IPv4' && !item.internal) return item.address
    }
  }
  return '127.0.0.1'
}

/**
 * /captcha/* 的请求头：真机 HAR 里这类请求只带 bdturing 自己的公钥 cookie。
 * 串入 passport 会话会暴露「同一 did 既像浏览器又持有 App 会话」，实测反而被判 5014。
 */
async function sendCaptcha (target: string, method: 'GET' | 'POST', body: Buffer, type: string | undefined, dev: Dev, ids: Ids, sign: boolean): Promise<Res> {
  const u = new URL(target)
  if (!PROXY_ALLOW.test(u.hostname)) throw new Error(`拒绝代理: ${u.hostname}`)
  const headers: Array<[string, string]> = [
    ['user-agent', ua(dev)],
    ['x-ss-dp', String(dev.aid)],
    ['cookie', CAPTCHA_COOKIE],
  ]
  headers.push(['x-vc-bdturing-sdk-version', '4.2.1.cn'])
  // 真机 /captcha/get 没有 body 也带 content-type
  headers.push(['content-type', type ?? 'application/json; charset=utf-8'])
  if (sign) {
    // 真机 /captcha/verify 带设备证书；缺它等于声明「有 App 会话却没有设备凭证」
    if (ids.client_key) headers.push(['x-bd-client-key', ids.client_key])
    try {
      const sig = soSign(target, body.length ? body : undefined, { deviceId: ids.device_id, installId: ids.iid })
      for (const [k, v] of Object.entries(sig)) headers.push([k, v])
    } catch (e) {
      log.warn(`verify 签名失败，服务端会按风控处理：${String(e).slice(0, 200)}`)
    }
  }
  return request({ url: target, method, headers, body: body.length ? body : undefined })
}

/** 非 /captcha/* 的 JSB 请求原样转发：补上真机静态头与会话票据才像 App 调用 */
async function sendRaw (target: string, method: 'GET' | 'POST', body: Buffer, type: string | undefined, dev: Dev, auth: Auth): Promise<Res> {
  const u = new URL(target)
  if (!PROXY_ALLOW.test(u.hostname)) throw new Error(`拒绝代理: ${u.hostname}`)
  const headers: Array<[string, string]> = [
    ['host', u.hostname],
    ['user-agent', ua(dev)],
    ['x-ss-dp', String(dev.aid)],
    ['x-vc-bdturing-sdk-version', '4.2.1.cn'],
    ['x-tt-request-tag', 'n=1;t=0;s=-1;p=0'],
    ['x-bd-kmsv', '1'],
    ['sdk-version', '2'],
    ['accept-encoding', 'gzip, deflate, br'],
  ]
  const cookie = auth.cookie()
  if (cookie) headers.push(['cookie', cookie])
  const token = auth.tokens['x-tt-token']
  if (token) headers.push(['x-tt-token', token])
  if (auth.mfaToken) headers.push(['x-tt-passport-mfa-token', auth.mfaToken])
  const csrf = auth.csrf()
  if (csrf) headers.push(['x-tt-passport-csrf-token', csrf])
  headers.push(['x-tt-passport-verify-portrait', auth.portrait])
  if (body.length) headers.push(['content-type', type ?? 'application/json; charset=utf-8'])
  return request({ url: target, method, headers, body: body.length ? body : undefined })
}

async function terminalQr (url: string): Promise<void> {
  try {
    const qr = await import('qrcode')
    log.info(`\n${await qr.toString(url, { type: 'terminal', small: true })}`)
  } catch {
    // 未安装 qrcode 或终端不支持时只留链接
  }
}

/** JSB network.request 的参数（Java 侧按 url/method/query/data 解析） */
interface JsbReq {
  url?: string
  method?: string
  query?: Record<string, unknown>
  data?: unknown
}

/** 页面里的相对地址/验证域统一换成决策声明的 App 接入点，其余 query 原样保留 */
function jsbTarget (raw: string, query: Record<string, unknown> | undefined, challenge: Challenge): string {
  const u = new URL(raw, PAGE_HOST)
  const q = new URLSearchParams(u.search)
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== null && v !== undefined) q.set(k, String(v))
  }
  const base = new URL(appHost(challenge))
  return `${base.origin}${u.pathname}?${q.toString()}`
}

/** 起本地验证服务；返回的 Slide 在 verify 返回 200 时 wait() 立即完成 */
export async function serve (opts: SlideInput): Promise<Slide> {
  const { challenge, dev, ids, auth } = opts
  const port = opts.port ?? 8787
  const hits: string[] = []
  let settle!: (ok: boolean) => void
  let settled = false
  let result: Result = 'timeout'
  /** 自动过滑块正在换题重试期间，5014 只是当次拒绝，不能在这里提前结束 */
  let auto = false
  let getRes: GetRes | null = null
  let verifyText = ''
  /** 页面 JSB 请求的响应存在 Node 侧：SDK 走桥之后，浏览器里不再有 /captcha/* 的响应可监听 */
  const net: Net = {
    get: () => getRes,
    verify: () => verifyText,
    clear: () => {
      getRes = null
      verifyText = ''
    },
  }
  const verified = new Promise<boolean>(resolve => {
    settle = resolve
  })
  const timer = setTimeout(() => {
    log.warn(`等待滑块超时（${Math.round((opts.timeoutMs ?? 300_000) / 1000)}s）`)
    finish('timeout')
  }, opts.timeoutMs ?? 300_000)
  /** 只认第一次结果：verify 200、自动失败、超时、关闭可能并发触发 */
  const finish = (r: Result): void => {
    if (settled) return
    settled = true
    result = r
    clearTimeout(timer)
    settle(r === 'ok')
  }

  /** JSB 的 network.request：页面把请求交给「原生」，这里就是那个原生 */
  const forward = async (raw: string, method: 'GET' | 'POST', body: Buffer, type: string | undefined): Promise<Res> => {
    const path = new URL(raw).pathname
    const isCaptcha = /\/captcha\/(get|verify|i18n)$/i.test(path)
    const isVerify = /\/captcha\/verify$/i.test(path)
    hits.push(`${method} ${raw.slice(0, 200)}`)
    log.info(`${method} ${path}${body.length ? ` body=${body.length}B` : ''}`)
    const out = isCaptcha
      ? await sendCaptcha(raw, method, body, type, dev, ids, isVerify)
      : await sendRaw(raw, method, body, type, dev, auth)
    log.info(`${method} ${path} → ${out.status} logid=${out.headers['x-tt-logid'] ?? '-'} ${out.text.slice(0, 300)}`)
    if (/\/captcha\/get$/i.test(path)) getRes = out.json as GetRes | null
    if (!isVerify) return out
    verifyText = out.text
    const code = Number((out.json as { code?: number } | undefined)?.code ?? -1)
    if (code === 200) {
      finish('ok')
      return out
    }
    // 5014 是设备/网络的「环境判定」，与答案对错、冷却时长都无关：继续拖只会继续 5014
    if (out.text.includes('5014')) {
      // 自动模式内部会换题重试（真机 HAR 第 73→93 条），这里结束会让第二题永远跑不到
      if (auto) return out
      log.warn('verify 5014（环境判定），需换网络后重试')
      finish('cool')
      return out
    }
    log.warn(`verify 未通过 code=${code}`)
    return out
  }

  const jsb = async (raw: Buffer, res: http.ServerResponse): Promise<void> => {
    let msg: { func?: string; params?: JsbReq }
    try {
      msg = JSON.parse(raw.toString('utf8')) as { func?: string; params?: JsbReq }
    } catch {
      res.writeHead(400, { 'content-type': 'application/json' })
      res.end('{"code":400}')
      return
    }
    const func = String(msg.func ?? '')
    if (!/network\.request$/.test(func)) {
      // dialogSize/getTouch/getSensor 等由原生处理的调用，Node 侧没有等价动作，回空对象即可
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      res.end('{}')
      return
    }
    const p = msg.params ?? {}
    const url = String(p.url ?? '')
    if (!url) {
      res.writeHead(400, { 'content-type': 'application/json' })
      res.end('{"code":400}')
      return
    }
    const method = String(p.method ?? 'get').toUpperCase() === 'POST' ? 'POST' : 'GET'
    const target = jsbTarget(url, p.query, challenge)
    const data = p.data
    const body = data === undefined || data === null || data === ''
      ? Buffer.alloc(0)
      : Buffer.from(typeof data === 'string' ? data : JSON.stringify(data))
    try {
      const out = await forward(target, method, body, undefined)
      res.writeHead(200, {
        'content-type': out.headers['content-type'] ?? 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'access-control-allow-origin': '*',
      })
      res.end(out.body)
    } catch (e) {
      log.warn(`${method} ${new URL(target).pathname} 失败：${String(e)}`)
      res.writeHead(502, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ code: 502, message: String(e) }))
    }
  }

  const route = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    const u = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`)
    const method = (req.method ?? 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET'
    const ip = String(req.headers['x-forwarded-for'] ?? req.socket.remoteAddress ?? '-')
    const uaText = String(req.headers['user-agent'] ?? '-')
    if (method === 'GET' && (u.pathname === '/' || u.pathname === '/slide') && RMC_DIR) {
      log.info(`打开验证页 ip=${ip} ua=${uaText.slice(0, 160)}`)
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
      res.end(markup(dev, ids, challenge))
      return
    }
    // 两个 CDN 资源改由本地发：离线也能用，且脚本路径决定 wasm 的相对地址
    if (method === 'GET' && RMC_DIR && (u.pathname === '/captcha-sdk.js' || u.pathname.endsWith('/index.wasm'))) {
      const isWasm = u.pathname.endsWith('/index.wasm')
      const body = readFileSync(join(RMC_DIR, isWasm ? WASM : SDK))
      const type = isWasm ? 'application/wasm' : 'application/javascript; charset=utf-8'
      res.writeHead(200, { 'content-type': type, 'content-length': String(body.length), 'cache-control': 'no-store' })
      res.end(body)
      return
    }
    if (u.pathname === '/jsb') {
      await jsb(await readBody(req), res)
      return
    }
    // SDK 埋点收下即丢：转发会污染设备指纹
    if (/^\/(monitor_web|monitor_browser)\//.test(u.pathname)) {
      res.writeHead(204)
      res.end()
      return
    }
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' })
    res.end('not found')
  }

  const server = http.createServer((req, res) => {
    void route(req, res).catch(e => {
      res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' })
      res.end(`server error: ${String(e)}`)
    })
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '0.0.0.0', () => resolve())
  })

  const url = `http://${lanIp()}:${port}/slide`
  log.info(`本地验证页已启动：${url}`)
  log.info(`手机需与电脑同网；打不开请放行 Node 入站端口 ${port}`)
  log.info(`票据 ${challenge.verifyTicket || '(无)'} 决策来源 ${String(challenge.decision['from'] ?? '-')}，拖动通过后自动继续登录`)
  await opts.onUrl?.(url)
  void terminalQr(url)
  // 页面环境必须伪装成 decision 声明的真机，否则 /captcha/get 直接 5014；
  // 自动方案失败不影响扫码手动拖，两边谁先过都算数
  if (process.env.DY_AUTO === '0') {
    log.info('DY_AUTO=0：跳过自动过滑块，等待手机打开验证页手动拖')
  } else {
    log.info('已开始自动过滑块（本机 Edge/Chrome），失败仍可手机扫码手动拖')
    auto = true
    void solve({ url: `http://127.0.0.1:${port}/slide`, dev, net, done: () => settled })
      .then(step => {
        if (step) finish(step)
      })
      .catch(e => log.warn(`自动过滑块异常: ${String(e).slice(0, 160)}`))
      .finally(() => {
        auto = false
      })
  }

  return {
    url,
    port,
    hits,
    wait: () => verified.finally(() => {
      settled = true
      clearTimeout(timer)
      server.close()
    }),
    result: () => result,
    close: () => {
      finish('closed')
      server.close()
    },
  }
}
