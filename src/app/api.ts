/** passport 请求：静态头模板 → 注入会话 → 组 body → SO 签名 → 发送 */
import { gzipSync } from 'node:zlib'
import { randomBytes } from 'node:crypto'
import type { Auth } from './auth.js'
import type { Dev, Ids } from './types.js'
import { buildUrl, panelQuery, passportQuery, ua } from './conf.js'
import { request, type Res } from './http.js'
import { ssStub, zstdCompress } from './codec.js'
import { ttEncrypt } from './crypt.js'
import { strip, type HeaderPair } from './sign/index.js'
import { soSign } from './so/index.js'
import { ask, report } from './turing.js'
import { clientData, head, staticSign } from './guard.js'
import { certBody, csr } from './cert.js'
import { createLog } from '../session/log.js'

const log = createLog({ tag: 'cert' })

const HOST = 'api5-normal-lf.amemv.com'
/** ticket-guard 证书签发走安全域，与业务域分开 */
const SEC_HOST = 'security.snssdk.com'
/** boot 用的设备证明入口 */
const BOOT = '/passport/user_info/get_sec_ts/'
/** 预热入口：真机取码前必带 odin_tt，该接口未登录也会下发 */
const INFO = '/passport/account/info/v2/'
/** odin_tt 有效期约 31s：留余量按 30s 刷新 */
const WARM_TTL = 30_000
/** 官方整段扫码只取一次 sec-ts（抓包 114s 未重取）；重取会换票并让换码后的轮询判 7 */
const SEC_TTL = 300_000

export type Encoding = 'zstd' | 'plain' | 'tt'

export interface Send {
  auth: Auth
  dev: Dev
  ids: Ids
  path: string
  /** 覆盖域名：证书签发域与业务域不同 */
  host?: string
  /** true = query 只保留 cdid：安全域换证发生在身份绑定前，带 device_id/iid 会被判未注册 */
  anon?: boolean
  /** null = GET；string = form；Buffer = 已加密载荷（raw） */
  body?: string | Buffer | null
  enc?: Encoding
  /** 面板参数对应的 scene：账户接口 normal，扫码登录 login（40.5.0 真机同款） */
  panel?: string
  /** 额外 query 参数（如 update_scene=boot） */
  params?: Record<string, string | number>
  /** true = body 只作参数拼进 query，实际不带载荷（真机 check_qrconnect 即如此） */
  queryOnly?: boolean
  /** 覆盖请求方法；无载荷时默认 GET */
  method?: 'GET' | 'POST'
  extra?: Record<string, string>
  /** 覆盖 x-tt-request-tag：登录入口必须 s=-1，服务端才会下发 shark_admin 决策头 */
  tag?: string
  /** true = 带 x-tt-passport-verify-portrait：真机只在验证类接口（send_code/login/verify）才带 */
  portrait?: boolean
  timeoutMs?: number
  /** false = 不处理 bdturing 40000（上报请求自身必须关闭，避免套娃） */
  turing?: boolean
  /** false = 跳过 ticket-guard 注入与 boot（boot 请求自身必须关闭，避免递归） */
  guard?: boolean
                  /** 设备证明迭代版本：真机业务请求用 3，缺省 2；用于实验确认确认阶段口径 */
  iter?: 2 | 3
  /** 覆盖设备证明里的 display-os-version：扫码 pad 画像与真机材料版本不同，需显式声明 */
  os?: string
  /** 首次 boot 的迭代版本：扫码链路用 2，缺省 3（注册口径） */
  bootIter?: 2 | 3
  /** 首次 boot 是否带 client-data：扫码链路不带 */
  bootData?: boolean
  /** true = 不换服务端证书：模拟器扫码全程用自签 pub. 证书，服务端只认这种形态 */
  noCert?: boolean
}

/** x-tt-trace-id 是 TTNet 生成的链路号：32hex + 其前 16hex */
function traceId (): string {
  const id = randomBytes(16).toString('hex')
  return `00-${id}-${id.slice(0, 16)}-01`
}

/** 真机静态头（顺序敏感） */
function base (dev: Dev, ids: Ids): HeaderPair[] {
  const list: HeaderPair[] = [
    ['sdk-version', '2'],
    ['passport-sdk-version', '60755'],
    // 手机画像按真机口径声明 ab_1 并带 app-id/multi-sids；平板扫码照模拟器用 ab_0 且不带这两项
    ['passport-sdk-settings', `x-tt-token,sec_user_id,device_transfer_s_0,device_transfer_ab_${dev.pad ? 0 : 1}`],
    ['passport-sdk-sign', 'x-tt-token,sec_user_id'],
    ['x-ss-dp', String(dev.aid)],
    ...(dev.pad
      ? []
      : ([['x-tt-app-id', String(dev.aid)], ['x-tt-multi-sids', 'none']] as HeaderPair[])),
    ['x-tt-request-tag', 'n=0;s=-1;p=0'],
    ['x-vc-bdturing-sdk-version', '4.2.1.cn'],
    ['user-agent', ua(dev)],
  ]
  if (ids.device_dtrait) list.splice(1, 0, ['x-tt-device-dtrait', ids.device_dtrait])
  if (ids.dtrait_token) list.splice(1, 0, ['x-tt-device-dtrait-token', ids.dtrait_token])
  if (ids.client_key) list.push(['x-bd-client-key', ids.client_key])
  return list
}

function upsert (list: HeaderPair[], name: string, value: string | undefined): void {
  if (!value) return
  const i = list.findIndex(([n]) => n.toLowerCase() === name)
  if (i >= 0) list[i] = [list[i][0], value]
  else list.push([name, value])
}

function query (dev: Dev, ids: Ids, panel?: string, extra?: Record<string, string | number>, anon = false): URLSearchParams {
  const q = passportQuery(dev, ids, {
    language: 'zh',
    first_launch_timestamp: ids.first_install,
    last_deeplink_update_version_code: 0,
    is_guest_mode: 0,
    app_type: 'normal',
    minor_status: 0,
    is_preinstall: 0,
    need_personal_recommend: 1,
    is_android_fold: 0,
    cronet_version: '295fdb87_2026-08-31',
    ttnet_version: '4.2.301.9-douyin',
    ...extra,
  })
  if (anon) for (const k of ['device_id', 'iid', 'klink_egdi']) q.delete(k)
  return panel ? panelQuery(q, panel) : q
}

/** 取/复用 sec-ts：注册与业务请求共用同一套证明材料，缺票时先 boot */
export async function boot (auth: Auth, dev: Dev, ids: Ids, os?: string, iter: 2 | 3 = 3, data = true): Promise<string> {
  if (auth.sec && Date.now() - auth.secAt < SEC_TTL) return auth.sec
  const ts = Math.floor(Date.now() / 1000)
  // 注册链路必须迭代 3 并带 client-data（迭代 2 取到的票注册直接回 device_id=0）；
  // 扫码链路照模拟器用迭代 2 且不带 client-data，否则 sec-ts 与后续 check 的迭代口径不一致
  const extra: HeaderPair[] = data ? [['bd-ticket-guard-client-data', clientData(ids, BOOT, '', ts)]] : []
  const res = await once({
    auth,
    dev,
    ids,
    path: BOOT,
    params: { update_scene: 'boot' },
    body: 'update_scene=boot',
    enc: 'zstd',
    guard: false,
    iter,
    tag: 't=0;n=1',
    extra: Object.fromEntries(head(dev, ids, iter, extra, undefined, os)),
  })
  const sec = res.headers['bd-ticket-guard-sec-ts']
  // 官方这些补充头来自持久化存储；先确认 boot 是否会下发，再决定是否需要外部材料
  const want = ['session-tlb-tag', 'token-tlb-tag', 'x-tt-token-supplement', 'bd-ticket-guard-key-sign']
  log.info(`boot 响应 sec-ts=${sec ? `len${sec.length}` : '无'} 补充头=${want.filter(k => res.headers[k]).map(k => `${k}=len${res.headers[k].length}`).join(',') || '无'}`)
  if (sec) {
    auth.sec = sec
    auth.secAt = Date.now()
  }
  return auth.sec
}

/** 真机会在正常浏览中拿到 odin_tt（TTNet 反爬 cookie）；全新会话缺失时 passport 会兜底判 7 */
export async function warm (auth: Auth, dev: Dev, ids: Ids): Promise<void> {
  if (auth.jar.has('odin_tt') && Date.now() - auth.warmAt < WARM_TTL) return
  auth.warmAt = Date.now()
  await once({ auth, dev, ids, path: INFO, panel: 'normal', body: null })
}

/** 发一条 passport 请求，成功与否都回写会话 cookie/头 */
export async function send (init: Send): Promise<Res> {
  if (init.guard !== false) {
    await boot(init.auth, init.dev, init.ids, init.os, init.bootIter, init.bootData ?? init.bootIter !== 2)
    // 扫码链路照模拟器用自签 pub. 证书；换成服务端签发证书后设备证明与二维码会话对不上，轮询直接判 7
    if (init.noCert !== true) await regCert(init)
    await warm(init.auth, init.dev, init.ids)
  }
  const res = await once(init)
  if (init.turing === false) return res
  // 40000 是服务端要求先做静默采集：上报成功后原请求重放一次即可放行
  const a = ask(res)
  if (!a || !(await report(a, init.dev, init.ids, init.auth))) return res
  // 已成功的请求不再重放：重放只为「放行」被拦下的请求，成功响应再发一次
  // 会把 send_code 打成 1206 频控，反而丢掉真正的成功结果
  if (res.headers['bd-tt-error-code'] === '0') return res
  // 采集后重放要对齐真机滑块重试形态：登录入口补 bdr-cnt/retry 头，否则服务端不认这次重放、仍回 7
  if (init.tag?.includes('s=-1')) {
    return once({
      ...init,
      tag: 'bdr-cnt=1;n=0;s=-1;p=0',
      extra: { ...(init.extra ?? {}), 'x-tt-bdturing-retry': '1', 'x-tt-passport-replay-params': '{}' },
    })
  }
  return once(init)
}

/**
 * 端上通用请求头：passport 与 bdturing 请求共用同一套会话与设备证明。
 * 真机的 /captcha/get|verify 带完整 passport cookie、x-tt-token、csrf、ticket-guard 头，
 * 少了这些挑战票据无法归属到会话，verify 会被判环境异常（5014）。
 */
export function headOf (auth: Auth, dev: Dev, ids: Ids, tag: string, guard = true, extra?: Record<string, string>, portrait = false, iter: 2 | 3 = 2, os?: string): HeaderPair[] {
  const headers = strip(base(dev, ids))
  const cookie = auth.cookie()
  if (cookie) headers.push(['cookie', cookie])
  upsert(headers, 'x-tt-passport-csrf-token', auth.csrf())
  upsert(headers, 'x-tt-dt', ids.device_token)
  if (portrait) {
    upsert(headers, 'x-tt-passport-verify-portrait', auth.portrait)
    upsert(headers, 'x-tt-passport-verify-portrait-outer', auth.portrait)
  }
  upsert(headers, 'x-tt-passport-trace-id', auth.traceId)
  upsert(headers, 'x-tt-passport-mfa-token', auth.mfaToken)
  upsert(headers, 'd-ticket', auth.dTicket)
  // kmsv 是登录态标记：真机所有登录前请求都不带，登录后才置 1
  if (auth.sessionid) headers.push(['x-bd-kmsv', '1'])
  // TTNet 每次请求都会带的时间/链路头；缺失会被当成非端上请求
  const ms = Date.now()
  upsert(headers, 'activity_now_client', String(ms))
  upsert(headers, 'x-ss-req-ticket', String(ms))
  upsert(headers, 'x-tt-trace-id', traceId())
  for (const n of ['x-tt-token', 'x-tt-token-supplement', 'token-tlb-tag', 'session-tlb-tag']) upsert(headers, n, auth.tokens[n])
  upsert(headers, 'x-tt-request-tag', tag)
  for (const [k, v] of Object.entries(extra ?? {})) upsert(headers, k.toLowerCase(), v)
  // 设备证明与新注册的 device_id 绑定；自造的 x-bb-* 与真机同源材料不一致，扫码确认后会被判 7
  // 迭代版本与真机抓包一致（2）；static-sign 回执 1003 是材料版本提示，不影响业务请求
  if (guard && auth.sec) {
    const cert = auth.cert ? Buffer.from(auth.cert, 'utf8').toString('base64') : undefined
    for (const [k, v] of head(dev, ids, iter, [
      ['bd-ticket-guard-static-sign', staticSign(ids, auth.sec)],
      ['bd-ticket-guard-sec-ts', auth.sec],
    ], cert, os)) upsert(headers, k, v)
  }
  return headers
}

/**
 * 真机取码前先换一张服务端签发的客户端证书：只有 pub.<公钥> 自签证明时，
 * 高风险账号扫码确认会被直接判 7（真机 HAR 在登录前必调 get_client_cert）。
 * 设备注册也在换证之后：device_register 的 client-cert 必须是服务端签发证书。
 */
export async function regCert (init: Send): Promise<void> {
  if (init.auth.cert) return
  try {
    const res = await once({
      auth: init.auth,
      dev: init.dev,
      ids: init.ids,
      host: SEC_HOST,
      path: '/passport/ticket_guard/get_client_cert/',
      body: certBody(csr(init.ids)),
      enc: 'zstd',
      params: { md: 1 },
      anon: true,
      // 真机证书申请用专用入口标记，沿用登录标记会被安全域判异常（error 6）
      tag: 't=1;n=1',
    })
    const data = (res.json as { data?: { cert?: string; server_data?: string } } | null)?.data
    if (data?.cert) {
      init.auth.cert = data.cert
      log.info(`换证成功 len=${data.cert.length} head=${JSON.stringify(data.cert.slice(0, 40))}`)
      // server_data=1 时官方会拿到服务端票据（key-sign/static-ts-sign 来源）
      const sd = data.server_data ?? ''
      log.info(`换证 data keys=${Object.keys(data).join(',')} server_data len=${sd.length} head=${JSON.stringify(sd.slice(0, 120))}`)
      const tg = Object.entries(res.headers).filter(([k]) => k.toLowerCase().includes('ticket-guard'))
      log.info(`换证响应 ticket-guard 头 ${JSON.stringify(tg).slice(0, 600)}`)
      return
    }
    log.warn(`换证未通过 status=${res.status} body=${JSON.stringify(res.json).slice(0, 200)}`)
  } catch (e) {
    // 换证失败不阻断登录，下一条请求会重试
    log.warn(`换证异常: ${e instanceof Error ? e.message : String(e)}`)
  }
}

async function once (init: Send): Promise<Res> {
  const { auth, dev, ids } = init
  const q = query(dev, ids, init.panel, init.params, init.anon === true)
  // 真机把表单参数并进查询串、载荷留空；两者都发会多出一份不一致的副本
  if (init.queryOnly && typeof init.body === 'string') {
    for (const [k, v] of new URLSearchParams(init.body)) if (!q.has(k)) q.set(k, v)
  }
  const url = buildUrl(init.host ?? HOST, init.path, q)
  const headers = headOf(auth, dev, ids, init.tag ?? 'n=0;s=-1;p=0', init.guard !== false, init.extra, init.portrait === true, init.iter, init.os)

  let payload: Buffer | undefined
  let signText: string | undefined
  let signBytes: Buffer | undefined
  const body = init.queryOnly ? null : init.body
  if (body !== null && body !== undefined) {
    const enc = init.enc ?? 'zstd'
    if (Buffer.isBuffer(body)) {
      payload = body
      signBytes = body
      headers.push(['content-type', 'application/octet-stream'])
    } else if (enc === 'tt') {
      // x-ss-stub 与 X-Gorgon 都按 ttEncrypt 密文算；gzip 只是传输层，若按压缩后算会被判 7
      const plain = Buffer.from(body, 'utf8')
      const encrypted = ttEncrypt(plain)
      payload = gzipSync(encrypted)
      signBytes = encrypted
      headers.push(['content-type', 'application/x-www-form-urlencoded; charset=UTF-8'])
      headers.push(['x-bd-content-encoding', 'gzip'])
      headers.push(['x-tt-encrypt-info', '1'])
      headers.push(['x-tt-cipher-version', '1.0.0'])
      headers.push(['x-ss-stub', ssStub(encrypted)])
    } else {
      const plain = Buffer.from(body, 'utf8')
      payload = enc === 'zstd' ? zstdCompress(plain) : plain
      // 签名用明文，zstd 仅传输层
      signText = body
      headers.push(['content-type', 'application/x-www-form-urlencoded; charset=UTF-8'])
      if (enc === 'zstd') headers.push(['x-bd-content-encoding', 'zstd'])
      headers.push(['x-ss-stub', ssStub(plain)])
    }
    headers.push(['content-length', String(payload.length)])
  }
  headers.push(['accept-encoding', 'gzip, deflate, br'])

  // 六神头必须由 .so 生成：纯算的 x-gorgon arg1 段与真机不一致，服务端会判 7
  const bits = signBytes ?? (signText !== undefined ? Buffer.from(signText, 'utf8') : undefined)
  const sig = soSign(url, bits, { deviceId: ids.device_id, installId: ids.iid })
  for (const [k, v] of Object.entries(sig)) {
    // x-ss-stub 按传输前的密文/明文算，与 SO 内的摘要口径不同，保留本地值
    if (k !== 'x-ss-stub') upsert(headers, k, v)
  }

  const res = await request({ url, method: init.method ?? (payload ? 'POST' : 'GET'), headers, body: payload, timeoutMs: init.timeoutMs })
  auth.absorb(res.setCookie)
  auth.lastHeaders = res.headers
  auth.take(res.headers)
  // 0 才是验签通过；1102 是真机未启用设备证明时的正常回执，只有其余值才是材料被拒
  const st = res.headers['bd-ticket-guard-sign-res-static-sign']
  if (st && st !== '0' && st !== '1102') log.warn(`设备证明回执 static-sign=${st} ${init.path}`)
  if (process.env.DY_DEBUG) {
    const q = headers.filter(([k]) => k.startsWith('bd-ticket-guard')).map(([k, v]) => `${k}=${v}`).join(' ')
    const r = Object.entries(res.headers)
      .filter(([k]) => k.startsWith('bd-ticket-guard') || k === 'session-tlb-tag' || k === 'token-tlb-tag' || k === 'x-tt-token-supplement')
      .map(([k, v]) => `${k}=${v}`)
      .join(' ')
    log.info(`调试 ${init.path}{{REQ}}${q}{{RES}}${r}`)
    if (init.path.includes('check_qrconnect')) {
      const h = Object.fromEntries(headers)
      log.info(`轮询 dtrait=${h['x-tt-device-dtrait']?.slice(0, 26)} bb=${h['x-bb-data']?.slice(0, 20)} sig=${h['x-bb-signal']} stub=${h['x-ss-stub']}`)
      const j = res.json as { data?: { error_code?: unknown } } | null
      if (Number(j?.data?.error_code ?? 0) !== 0) log.info(`轮询响应 ${JSON.stringify(res.json)}`)
    }
  }
  return res
}
