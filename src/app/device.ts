/** 设备注册 + 激活：刷新失效设备凭据（passport 报 7 的系统繁忙多因凭据失效） */
import { randomUUID } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import type { Ids } from './types.js'
import { request } from './http.js'
import { ssStub } from './codec.js'
import { ttEncrypt } from './crypt.js'
import { strip, type HeaderPair } from './sign/index.js'
import { soSign } from './so/index.js'
import { fill } from './ids.js'
import { proof } from './dtrait.js'
import { emulate } from './behavior.js'
import { msReport, statsCollect } from './mssdk.js'
import { boot, regCert } from './api.js'
import { Auth } from './auth.js'
import { regHead } from './guard.js'
import { BOOT_TS, DEV, ua } from './conf.js'
import { Jar } from '../session/jar.js'

/** 真机注册走 log.snssdk.com：dtrait_token 只在该域下发，缺它后续请求无法证明设备持有服务端令牌 */
const REG_HOST = 'https://log.snssdk.com'
const ACT_HOST = 'https://klink.amemv.com'
const REG_PATH = '/service/2/device_register/'
const ACT_PATH = '/service/2/app_alert_check/'
/** 新设备注册只下发 dtrait 公钥并置 bind_dtrait，要用加密画像单独换 dtrait_token */
const BIND_PATH = '/service/2/dtrait/'
/** 40.5.0 版本级构建标识与 rom 版本号：扫码用模拟器的 b609236 + 1171，手机画像用真机 rom 号 */
export const RELEASE_BUILD = 'b609236_20260911_505421ac-adbf-11f1-8691-32be73c2ea24'
export const ROM = DEV.pad ? '1171' : 'V17.0.0'

/** 注册与登录必须共用同一套画像：服务端按 device_id 记住注册画像，登录时不一致会在扫码确认阶段判 7 */
const APP = {
  aid: String(DEV.aid),
  appName: DEV.appName,
  pkg: DEV.packageName,
  versionCode: String(DEV.versionCode),
  versionName: DEV.versionName,
  manifestVersionCode: String(DEV.manifestVersionCode),
  updateVersionCode: String(DEV.updateVersionCode),
  osVersion: DEV.osVersion,
  osApi: String(DEV.osApi),
  build: DEV.build,
  romVersion: DEV.romVersion,
  deviceType: DEV.deviceType,
  deviceBrand: DEV.deviceBrand,
  hostAbi: DEV.hostAbi,
  resolution: DEV.resolution,
  dpi: String(DEV.dpi),
  channel: DEV.channel,
  mccMnc: DEV.mccMnc,
  pad: DEV.pad ? '1' : '0',
} as const

const UA = ua(DEV)

const SDK_VERSION = '3.7.3-rc.116-douyin'
/** APK 签名证书 MD5，同版本恒定 */
export const SIG_HASH = 'aea615ab910015038f73c47e45d21466'

export interface DevOpts {
  host?: string
  /** 注册后是否激活，默认 true */
  activate?: boolean
  timeoutMs?: number
}

interface Reg {
  openudid: string
  cdid: string
  clientudid: string
  oaid: string
  req_id: string
  firstInstall: number
  device_id?: string
  iid?: string
  klink_egdi?: string
}

/** 注册上报的装机时间只用于 apk_first_install_time；first_launch_timestamp 是本次启动（与真机一致） */
function regOf (ids: Ids): Reg {
  const now = Math.floor(Date.now() / 1000)
  return {
    openudid: ids.openudid,
    cdid: ids.cdid,
    clientudid: ids.clientudid,
    oaid: ids.oaid,
    req_id: ids.req_id,
    firstInstall: ids.first_install || now - 7 * 86400,
    device_id: ids.device_id,
    iid: ids.iid,
    klink_egdi: ids.klink_egdi,
  }
}

function traceId (): string {
  return `00-${randomUUID().replace(/-/g, '')}-${randomUUID().replace(/-/g, '').slice(0, 16)}-01`
}

function regQuery (dev: Reg, ms: number): Array<[string, string]> {
  const now = Math.floor(ms / 1000)
  return [
    ['ac', 'wifi'],
    ['channel', APP.channel],
    ['aid', APP.aid],
    ['app_name', APP.appName],
    ['version_code', APP.versionCode],
    ['version_name', APP.versionName],
    ['device_platform', 'android'],
    ['os', 'android'],
    ['ssmix', 'a'],
    ['device_type', APP.deviceType],
    ['device_brand', APP.deviceBrand],
    ['language', 'zh'],
    ['os_api', APP.osApi],
    ['os_version', APP.osVersion],
    // 服务端按 openudid + cdid 认出既有设备；缺 openudid 一律当新装机（new_user=1，拿不到可信 device_token）
    ['openudid', dev.openudid],
    ['manifest_version_code', APP.manifestVersionCode],
    ['resolution', APP.resolution],
    ['dpi', APP.dpi],
    ['update_version_code', APP.updateVersionCode],
    ['_rticket', String(ms)],
    ['package', APP.pkg],
    ['mcc_mnc', APP.mccMnc],
    // 真机 first_launch = 本次启动秒（apk 安装时间在 body 的 apk_first_install_time，两者独立）
    ['first_launch_timestamp', String(BOOT_TS)],
    ['last_deeplink_update_version_code', '0'],
    ['cpu_support64', 'true'],
    ['host_abi', APP.hostAbi],
    ['is_guest_mode', '0'],
    ['app_type', 'normal'],
    ['minor_status', '0'],
    ['appTheme', 'light'],
    ['is_preinstall', '0'],
    ['need_personal_recommend', '1'],
    ['is_android_pad', APP.pad],
    ['is_pad_landscape', APP.pad],
    ['is_android_fold', '0'],
    ['md', '0'],
    ['cdid', dev.cdid],
    // 真机注册 query 带 oaid（未授权时为 64 个 0）；缺它服务端会把设备当模拟器/非官方渠道
    ['oaid', dev.oaid],
    ['cronet_version', '295fdb87_2026-08-31'],
    ['ttnet_version', '4.2.301.9-douyin'],
    ['use_store_region_cookie', '1'],
    ['ts', String(now)],
  ]
}

function actQuery (dev: Reg, ms: number): Array<[string, string]> {
  const now = Math.floor(ms / 1000)
  return [
    ['aid', APP.aid],
    ['app_name', APP.appName],
    ['package', APP.pkg],
    ['version_code', APP.versionCode],
    ['version_name', APP.versionName],
    ['manifest_version_code', APP.manifestVersionCode],
    ['update_version_code', APP.updateVersionCode],
    ['device_platform', 'android'],
    ['os', 'android'],
    ['ssmix', 'a'],
    ['ac', 'wifi'],
    ['channel', APP.channel],
    ['device_type', APP.deviceType],
    ['device_brand', APP.deviceBrand],
    ['os_api', APP.osApi],
    ['os_version', APP.osVersion],
    ['language', 'zh'],
    ['resolution', APP.resolution],
    ['dpi', APP.dpi],
    ['openudid', dev.openudid],
    ['cdid', dev.cdid],
    ['clientudid', dev.clientudid],
    ['cpu_support64', 'true'],
    ['host_abi', APP.hostAbi],
    ['is_guest_mode', '0'],
    ['app_type', 'normal'],
    ['minor_status', '0'],
    ['appTheme', 'light'],
    ['is_preinstall', '0'],
    ['need_personal_recommend', '1'],
    ['is_android_pad', APP.pad],
    ['is_pad_landscape', APP.pad],
    ['is_android_fold', '0'],
    ['timezone', '8'],
    ['custom_bt', '1'],
    ['req_id', dev.req_id],
    ['ts', String(now)],
    ['_rticket', String(ms)],
  ]
}

/** ss_app_log 结构 */
function regBody (dev: Reg, now = Date.now()): string {
  const pad = APP.pad === '1'
  const header = {
    display_name: '抖音',
    update_version_code: Number(APP.updateVersionCode),
    manifest_version_code: Number(APP.manifestVersionCode),
    app_version_minor: '',
    aid: Number(APP.aid),
    channel: APP.channel,
    package: APP.pkg,
    app_version: APP.versionName,
    version_code: Number(APP.versionCode),
    sdk_version: SDK_VERSION,
    sdk_target_version: 29,
    git_hash: 'fe95b95',
    os: 'Android',
    os_version: APP.osVersion,
    os_api: Number(APP.osApi),
    device_model: APP.deviceType,
    device_brand: APP.deviceBrand,
    // 模拟器是 Intel 宿主上的 Samsung 镜像；手机画像的厂商与 device_brand 一致
    device_manufacturer: pad ? 'Intel' : APP.deviceBrand,
    // 平板画像必须自报 pad：注册记住 device_category=phone 后，扫码确认阶段会因画像矛盾判 7
    device_category: pad ? 'pad' : 'phone',
    cpu_abi: APP.hostAbi,
    // release_build 是版本级构建标识，不是 Android Build fingerprint（后者只在 UA 里）
    release_build: pad ? RELEASE_BUILD : APP.build,
    density_dpi: Number(APP.dpi),
    // 真机 560dpi 的 display_density 是 "xxxhdpi"；模拟器抓包才是 "mdpi"
    display_density: pad ? 'mdpi' : 'xxxhdpi',
    resolution: APP.resolution.split('*').reverse().join('x'),
    language: 'zh',
    timezone: 8,
    access: 'wifi',
    not_request_sender: 0,
    // 模拟器抓包是英文全称 CHINA MOBILE；手机画像真机该字段为空串
    carrier: pad ? 'CHINA MOBILE' : '',
    mcc_mnc: APP.mccMnc,
    rom: ROM,
    rom_version: APP.romVersion,
    cdid: dev.cdid,
    sig_hash: SIG_HASH,
    openudid: dev.openudid,
    clientudid: dev.clientudid,
    // 已注册设备的固定身份值要随注册体回传：真机 ss_app_log 带 device_id/install_id/klink_egdi，
    // 缺了服务端会把同一台设备当新装机，每次下发一套新值（new_user=1），设备信用无法累积
    ...(dev.device_id ? { device_id: dev.device_id } : {}),
    ...(dev.iid ? { install_id: dev.iid } : {}),
    ...(dev.klink_egdi ? { klink_egdi: dev.klink_egdi } : {}),
    // 模拟器上报 3 条 client_anpi；手机画像真机为空数组
    ipv6_list: pad
      ? [
          { type: 'client_anpi', value: 'FE80::EC85:FF44:821F:AA39' },
          { type: 'client_anpi', value: 'FD17:625C:F037:2:B439:8D47:24DD:19E4' },
          { type: 'client_anpi', value: 'FD17:625C:F037:2:3C51:7AE7:6BBA:1B04' },
        ]
      : [],
    region: 'CN',
    tz_name: 'Asia/Shanghai',
    tz_offset: 28800,
    sim_region: 'cn',
    sim_serial_number: [],
    // 手机画像真机声明 OAID 采集并上报 oaid 对象；模拟器两者都没有
    ...(pad
      ? {}
      : {
          oaid: {
            req_id: randomUUID(),
            hw_id_version_code: 'null',
            take_ms: '0',
            is_track_limited: 'true',
            query_times: '1',
            id: dev.oaid,
            time: String(now),
          },
        }),
    oaid_may_support: !pad,
    req_id: dev.req_id,
    device_platform: 'android',
    ...(pad ? {} : { pre_installed_channel: '' }),
    apk_first_install_time: dev.firstInstall * 1000,
    is_system_app: 0,
    sdk_flavor: 'china',
    guest_mode: 0,
  }
  return JSON.stringify({ magic_tag: 'ss_app_log', header, _gen_time: now })
}

function head (ms: number, stub?: string, extra: HeaderPair[] = []): HeaderPair[] {
  const list: HeaderPair[] = [
    ['content-type', 'application/json; charset=utf-8'],
    ['accept-encoding', 'gzip, deflate, br'],
    ['log-encode-type', 'gzip'],
    ['x-ss-dp', APP.aid],
    ['x-tt-request-tag', 't=0;n=1'],
    ['activity_now_client', String(ms)],
    ['x-ss-req-ticket', String(ms)],
    ['sdk-version', '2'],
    ['passport-sdk-settings', 'device_transfer_s_0,device_transfer_ab_0'],
    ['passport-sdk-version', '60755'],
    ['x-vc-bdturing-sdk-version', '4.2.1.cn'],
    ['x-tt-trace-id', traceId()],
    ['user-agent', UA],
  ]
  if (stub) list.push(['x-ss-stub', stub])
  return list.concat(extra)
}

function qs (list: Array<[string, string]>): string {
  return list.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&')
}

/** 注册请求：新装与绑定后各调一次，csrf 必须沿用同一值，否则服务端认为换人 */
async function post (ids: Ids, dev: ReturnType<typeof regOf>, csrf: string, opts: DevOpts): Promise<{ d: Record<string, unknown>; jar: Jar }> {
  const host = (opts.host ?? REG_HOST).replace(/\/$/, '')
  // 真机顺序：boot_check 取 sec_ts → get_client_cert 换证 → device_register；
  // 注册请求的 client-cert 必须是服务端签发证书，自签 pub. 画像直接判假
  const auth = new Auth()
  const sec = await boot(auth, DEV, ids)
  await regCert({ auth, dev: DEV, ids, path: '/passport/ticket_guard/get_client_cert/', guard: false })
  const ms = Date.now()
  // 40.5.0 注册体是 ttEncrypt(gzip(json))，明文 JSON 会被当成旧版客户端、不下发 store-region/ttreq
  const body = ttEncrypt(gzipSync(Buffer.from(regBody(dev, ms), 'utf8')), ms)
  const url = `${host}${REG_PATH}?${qs([['tt_data', 'a'], ...regQuery(dev, ms)])}`
  const headers = strip(
    head(ms, ssStub(body))
      .map(([k, v]) => (k === 'content-type' ? [k, 'application/octet-stream;tt-data=a'] : [k, v]) as HeaderPair)
      .concat([['cookie', `passport_csrf_token=${csrf}; passport_csrf_token_default=${csrf}`]])
      .concat(sec ? regHead(ids, sec, auth.cert ? Buffer.from(auth.cert, 'utf8').toString('base64') : undefined) : []),
  )
  const sig = soSign(url, new Uint8Array(body))
  const res = await request({
    url,
    method: 'POST',
    headers: [...headers, ...Object.entries(sig)],
    body,
    timeoutMs: opts.timeoutMs ?? 30000,
  })
  // store-region/ttreq 等设备级 cookie 只在注册响应下发，丢失后 passport 侧会被当成未初始化设备
  const jar = new Jar()
  jar.merge(`passport_csrf_token=${csrf}; passport_csrf_token_default=${csrf}`)
  for (const line of res.setCookie) jar.absorb(line)
  return { d: (res.json ?? {}) as Record<string, unknown>, jar }
}

async function reg (base: Ids, opts: DevOpts): Promise<Ids> {
  const dev = regOf(base)
  const csrf = randomUUID().replace(/-/g, '')
  const { d, jar } = await post(base, dev, csrf, opts)
  const deviceId = String(d.device_id_str ?? '')
  if (!deviceId || deviceId === '0') throw new Error(`device_register 失败：${JSON.stringify(d).slice(0, 200) || '无响应'}`)

  // 服务端偶发用空串表示「本次不下发」，不能拿它覆盖已有的固定身份值：设备身份一旦建立就要保持稳定，
  // 令牌被清空后下一次请求会被当成未登记设备，扫码确认阶段直接判 7
  const out = fill({
    ...base,
    ...dev,
    first_install: dev.firstInstall,
    device_id: deviceId,
    iid: String(d.install_id_str || base.iid || ''),
    device_token: String(d.device_token || base.device_token || ''),
    device_id_str: deviceId,
    install_id_str: String(d.install_id_str || base.install_id_str || ''),
    new_user: Number(d.new_user ?? 0),
    klink_egdi: String(d.klink_egdi || base.klink_egdi || ''),
    dtrait_pk1: String(d.dtrait_pk1 || base.dtrait_pk1 || ''),
    dtrait_pk2: String(d.dtrait_pk2 || base.dtrait_pk2 || ''),
    dtrait_pk1_version: String(d.dtrait_pk1_version || base.dtrait_pk1_version || ''),
    dtrait_pk2_version: String(d.dtrait_pk2_version || base.dtrait_pk2_version || ''),
    dtrait_token: String(d.dtrait_token || base.dtrait_token || ''),
    dtrait_version: Number(d.dtrait_version ?? base.dtrait_version ?? 0),
    bind_dtrait: d.bind_dtrait === undefined ? base.bind_dtrait : d.bind_dtrait === true,
    source: 'register',
    cookie: jar.header(),
  })
  // 新设备首次注册只给公钥和 bind_dtrait；绑定成功后再注册一次，服务端才会下发 dtrait_token
  if (!out.dtrait_token && out.bind_dtrait) {
    try {
      if (await bind(out, opts)) {
        const again = await post(out, regOf(out), csrf, opts)
        out.dtrait_token = tokenOf(again.d)
        out.cookie = again.jar.header()
      }
    } catch {
      // 绑定失败不让注册失败：设备身份仍可用于后续重试
    }
  }
  if (opts.activate !== false) await activate(out, opts)
  // 真机注册后立即有一串 AppLog/登录引导流量；不发会留下「注册后无活跃证据」的画像
  await emulate(out).catch(() => undefined)
  // mssdk 画像包：真机 send_code 前必有 ri/report，缺失是纯协议侧最后缺的时序之一
  await msReport(out)
  // Sword 加密的设备统计：send_code 前最后一块时序拼图
  await statsCollect(out)
  return out
}

/** 激活：app_alert_check（tt_info = base64(ttEncrypt(gzip(query)))）；每次启动都要重新激活 */
export async function activate (ids: Ids, opts: DevOpts = {}): Promise<boolean> {
  const host = (opts.host ?? ACT_HOST).replace(/\/$/, '')
  const dev = regOf(ids)
  const ms = Date.now()
  const ttInfo = ttEncrypt(gzipSync(Buffer.from(qs(actQuery(dev, ms)), 'utf8')), ms).toString('base64')
  const url = `${host}${ACT_PATH}?aid=${APP.aid}&tt_info=${encodeURIComponent(ttInfo)}`
  const headers = strip(head(ms, undefined, [['x-tt-dt', ids.device_token]])).filter(
    ([k]) => k !== 'content-type' && k !== 'x-ss-dp',
  )
  const sig = soSign(url, undefined, { deviceId: ids.device_id, installId: ids.iid })
  const res = await request({ url, headers: [...headers, ...Object.entries(sig)], timeoutMs: opts.timeoutMs ?? 30000 })
  const msg = String((res.json as { message?: string } | undefined)?.message ?? '')
  return res.status === 200 && (res.headers['bd-tt-error-code'] === '0' || msg === 'success')
}

/** 绑定响应把令牌放在顶层或 data（可能是 JSON 串）里，两种形态都要认 */
function tokenOf (v: unknown): string {
  if (!v || typeof v !== 'object') return ''
  const o = v as Record<string, unknown>
  if (typeof o.dtrait_token === 'string' && o.dtrait_token) return o.dtrait_token
  if (typeof o.data === 'string') {
    try {
      return tokenOf(JSON.parse(o.data))
    } catch {
      return ''
    }
  }
  return tokenOf(o.data)
}

/** dtrait 绑定：用 pk1 加密的设备画像登记公钥；成功只表示服务端受理，令牌要再注册一次才下发 */
async function bind (ids: Ids, opts: DevOpts): Promise<boolean> {
  const host = (opts.host ?? REG_HOST).replace(/\/$/, '')
  const ms = Date.now()
  const payload = proof(ids, ms)
  if (!payload) return false
  const body = Buffer.from(JSON.stringify({ device_id: ids.device_id, encrypted_dtrait: payload }), 'utf8')
  const url = `${host}${BIND_PATH}?req_id=${randomUUID()}`
  const sec = await boot(new Auth(), DEV, ids)
  const headers = strip(
    head(ms, ssStub(body))
      .concat([['cookie', ids.cookie ?? ''], ['x-tt-dt', ids.device_token ?? '']])
      .concat(sec ? regHead(ids, sec) : []),
  )
  const sig = soSign(url, new Uint8Array(body))
  const res = await request({
    url,
    method: 'POST',
    headers: [...headers, ...Object.entries(sig)],
    body,
    timeoutMs: opts.timeoutMs ?? 30000,
  })
  const o = (res.json ?? {}) as Record<string, unknown>
  return String(o.message ?? '') === 'success'
}

/** 注册新设备并激活；返回可直接复用的 Ids（由调用方持久化） */
export async function device (base: Ids, opts: DevOpts = {}): Promise<Ids> {
  return reg(fill(base), opts)
}
