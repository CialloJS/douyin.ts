/** 注册期行为补全：真机在 device_register 后立即拉 AppLog 配置、上报 activate 事件、拉登录引导；缺失会留下「注册后无活跃证据」的假设备画像 */
import { randomUUID } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { Auth } from './auth.js'
import { send } from './api.js'
import { request } from './http.js'
import { ssStub } from './codec.js'
import { ttEncrypt } from './crypt.js'
import { BOOT_TS, DEV, ua } from './conf.js'
import type { Ids } from './types.js'
import { strip, type HeaderPair } from './sign/index.js'
import { soSign } from './so/index.js'
import { RELEASE_BUILD, ROM, SIG_HASH } from './device.js'

// AppLog 专用域名：send() 只服务 passport 信封，AppLog 的 query/头集是另一套
const LOG_HOST = 'log0-misc-lf.amemv.com'
const LOG_MISC_HOST = 'log0-misc.amemv.com'

/** AppLog 设备头：与注册体同源，另有 install_id/device_id/push_sdk/custom 等 SDK 级字段 */
function appHeader (ids: Ids): Record<string, unknown> {
  return {
    openudid: ids.openudid,
    sdk_version: '2.14.0',
    package: DEV.packageName,
    channel: DEV.channel,
    display_name: '抖音',
    app_version: DEV.versionName,
    version_code: DEV.versionCode,
    timezone: 8,
    access: 'wifi',
    os: 'Android',
    os_version: DEV.osVersion,
    os_api: DEV.osApi,
    device_model: DEV.deviceType,
    device_brand: DEV.deviceBrand,
    device_manufacturer: DEV.deviceBrand,
    device_category: 'phone',
    language: 'zh',
    resolution: DEV.resolution.split('*').reverse().join('x'),
    display_density: 'mdpi',
    density_dpi: DEV.dpi,
    carrier: 'CHN-CT',
    mcc_mnc: DEV.mccMnc,
    clientudid: ids.clientudid,
    install_id: ids.iid,
    device_id: ids.device_id,
    sig_hash: SIG_HASH,
    aid: DEV.aid,
    push_sdk: [1, 2, 7, 8, 9],
    rom: ROM,
    release_build: RELEASE_BUILD,
    update_version_code: DEV.updateVersionCode,
    manifest_version_code: DEV.manifestVersionCode,
    app_version_minor: '',
    cpu_abi: DEV.hostAbi,
    not_request_sender: 0,
    rom_version: DEV.romVersion,
    region: 'CN',
    tz_name: 'Asia/Shanghai',
    tz_offset: 28800,
    sim_region: 'cn',
    custom: {
      is_android_fold: 0,
      filter_warn: 0,
      web_ua: `Mozilla/5.0 (Linux; Android ${DEV.osVersion}; ${DEV.deviceType} Build/${DEV.build}; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/156.0.8078.47 Mobile Safari/537.36`,
      is_android_pad: 0,
      loc_switch: false,
    },
    platform: 'Android',
    cdid: ids.cdid,
    sim_serial_number: [],
  }
}

/** AppLog 专用 query（真机 app_log/log_settings/device_sdk 同款参数集，不带 passport 参数） */
export function applogQuery (ids: Ids, ms: number): Array<[string, string]> {
  const list: Array<[string, string]> = [
    ['version_code', String(DEV.versionCode)],
    ['device_platform', DEV.devicePlatform],
    ['device_id', ids.device_id],
    ['aid', String(DEV.aid)],
    ['iid', ids.iid],
    ['tt_data', 'a'],
    ['klink_egdi', ids.klink_egdi ?? ''],
    ['ac', DEV.ac],
    ['channel', DEV.channel],
    ['app_name', DEV.appName],
    ['version_name', DEV.versionName],
    ['os', DEV.os],
    ['ssmix', DEV.ssmix],
    ['device_type', DEV.deviceType],
    ['device_brand', DEV.deviceBrand],
    ['language', 'zh'],
    ['os_api', String(DEV.osApi)],
    ['os_version', DEV.osVersion],
    ['manifest_version_code', String(DEV.manifestVersionCode)],
    ['resolution', DEV.resolution],
    ['dpi', String(DEV.dpi)],
    ['update_version_code', String(DEV.updateVersionCode)],
    ['_rticket', String(ms)],
    ['package', DEV.packageName],
    ['mcc_mnc', DEV.mccMnc],
    ['first_launch_timestamp', String(BOOT_TS)],
    ['last_deeplink_update_version_code', '0'],
    ['cpu_support64', DEV.cpuSupport64],
    ['host_abi', DEV.hostAbi],
    ['is_guest_mode', '0'],
    ['app_type', 'normal'],
    ['minor_status', '0'],
    ['appTheme', DEV.appTheme],
    ['is_preinstall', '0'],
    ['need_personal_recommend', '1'],
    ['is_android_pad', DEV.pad ? '1' : '0'],
    ['is_android_fold', '0'],
    ['ts', String(Math.floor(ms / 1000))],
    ['cdid', ids.cdid],
  ]
  return list.filter(([, v]) => v !== '')
}

function traceId (): string {
  const id = randomUUID().replace(/-/g, '')
  return `00-${id}-${id.slice(0, 16)}-01`
}

/** AppLog 独立信封：无 ticket-guard、无 passport csrf，仅设备 cookie + x-tt-dt + 签名头 */
async function applogPost (ids: Ids, cookie: string, host: string, path: string, json: string, ms: number, gzip: boolean): Promise<void> {
  const raw = gzip ? gzipSync(Buffer.from(json, 'utf8')) : Buffer.from(json, 'utf8')
  await applogBin(ids, cookie, host, path, ttEncrypt(raw, ms), ms)
}

/** AppLog 二进制体上报（stats_collect/dtrait 的 Sword 密文体），返回业务 JSON */
export async function applogBin (ids: Ids, cookie: string, host: string, path: string, body: Buffer, ms: number, extra: Array<[string, string]> = []): Promise<Record<string, unknown>> {
  const q = [...extra, ...applogQuery(ids, ms)].map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&')
  const url = `https://${host}${path}?${q}`
  const list: HeaderPair[] = [
    ['content-type', 'application/octet-stream;tt-data=a'],
    ['x-ss-stub', ssStub(body)],
    ['sdk-version', '2'],
    ['passport-sdk-version', '60755'],
    ['passport-sdk-settings', 'device_transfer_s_0,device_transfer_ab_0'],
    ['x-vc-bdturing-sdk-version', '4.2.1.cn'],
    ['x-ss-dp', String(DEV.aid)],
    ['x-tt-dt', ids.device_token],
    ['activity_now_client', String(ms)],
    ['x-ss-req-ticket', String(ms)],
    ['x-tt-trace-id', traceId()],
    ['x-tt-request-tag', 'n=1;s=0;p=0'],
    ['user-agent', ua(DEV)],
    ['accept-encoding', 'gzip, deflate, br'],
    ['cookie', cookie],
  ]
  list.push(['log-encode-type', 'gzip'], ['log-encode-token', '0'])
  const sig = soSign(url, new Uint8Array(body))
  const res = await request({
    url,
    method: 'POST',
    headers: strip([...list, ...Object.entries(sig)]),
    body,
    timeoutMs: 30000,
  })
  return (res.json ?? {}) as Record<string, unknown>
}

/** 依次补发注册后行为：登录引导 → activate 事件 → AppLog 配置；失败逐项吞掉不阻断 */
export async function emulate (ids: Ids): Promise<void> {
  const ms = Date.now()
  const header = appHeader(ids)
  const auth = new Auth(ids.cookie)
  // 登录引导与面板主题：真机进入登录页前必拉的账号 SDK 配置（query 带 md=0）
  for (const path of ['/passport/general/login_guiding_strategy/', '/passport/login/panel_theme/']) {
    try {
      await send({ auth, dev: DEV, ids, path, body: null, params: { md: 0 }, tag: 't=0;n=1;s=0;p=0' })
    } catch { /* 同上 */ }
  }
  // activate 事件：AppLog 独立信封 + gzip（真机 gzip/zstd 两变体都以 gzip 为基础形态）
  // datetime 是本地时间字符串（东八区）
  try {
    await applogPost(ids, auth.cookie(), LOG_MISC_HOST, '/service/2/app_log/', JSON.stringify({
      event: [],
      event_v3: [{ event: 'activate', params: { activation_time: ms, from: 'icon' }, datetime: new Date(ms + 8 * 3600_000).toISOString().slice(0, 19).replace('T', ' ') }],
      header,
      _gen_time: ms,
    }), ms, true)
  } catch { /* 行为补全失败不影响注册结果 */ }
  // AppLog 配置拉取：ttEncrypt 明文 JSON（不 gzip，真机 log_settings 无压缩壳）
  try {
    await applogPost(ids, auth.cookie(), LOG_HOST, '/service/2/log_settings/', JSON.stringify({
      magic_tag: 'ss_app_log',
      header,
      options: {},
      _gen_time: ms,
      event_filter: 1,
      event_filter_type: 0,
    }), ms, false)
  } catch { /* 同上 */ }
}
