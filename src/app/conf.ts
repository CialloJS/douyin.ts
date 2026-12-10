/** 设备默认画像、公共 query 与 URL 拼装 */
import type { Dev, Ids } from './types.js'

/** 本次进程启动时刻：真机所有请求的 first_launch_timestamp 都是冷启动秒，不是装机时间 */
export const BOOT_TS = Math.floor(Date.now() / 1000)

/**
 * 41.5.0 真机手机画像（2026-12-10）：服务端已对 40.5.0 下发 1049「版本过低」强制升级，
 * 版本四元组必须同步抬到 41.5.0 才能继续走 passport。
 */
const PHONE: Dev = {
  aid: 1128,
  appName: 'aweme',
  packageName: 'com.ss.android.ugc.aweme',
  versionCode: 410500,
  versionName: '41.5.0',
  manifestVersionCode: 410501,
  updateVersionCode: 41509900,
  devicePlatform: 'android',
  os: 'android',
  osApi: 37,
  osVersion: '17',
  build: 'CP2A.260605.016',
  romVersion: 'PLC110_16.0.10.500(CN01)',
  resolution: '1272*2603',
  dpi: 560,
  deviceType: 'PLC110',
  deviceBrand: 'OnePlus',
  cpuSupport64: 'true',
  hostAbi: 'arm64-v8a',
  channel: 'huawei_1128_64',
  ac: 'wifi',
  mccMnc: '46011',
  ssmix: 'a',
  appTheme: 'light',
  pad: false,
}

/**
 * 扫码走 pad 专属通道，服务端会把请求形态与设备画像交叉校验：
 * 模拟器抓包（唯一能走通扫码的样本）声明 AOSP 平板 / Android 15 / 1920*1080，
 * 手机画像即使带 is_android_pad=1 也会在确认阶段判 7。
 */
const PAD: Dev = {
  ...PHONE,
  osApi: 35,
  osVersion: '15',
  build: 'SQ1A.220205.002',
  romVersion: 'V417IR release-keys',
  resolution: '1920*1080',
  dpi: 280,
  deviceType: 'AOSP on Intel Platform',
  deviceBrand: 'SAMSUNG',
  mccMnc: '46000',
  pad: true,
}

/**
 * 注册画像必须与业务请求一致：平板画像跑手机号登录会被 passport 判 1049（版本过低/非官方渠道），
 * 手机画像跑扫码又会在确认阶段判 7。默认手机画像，扫码链路用 APP_PAD=1 启动进程。
 */
export const DEV: Dev = process.env.APP_PAD === '1' ? PAD : PHONE

/** 扫码固定用平板画像，与进程级 DEV 无关 */
export const QR_DEV: Dev = PAD

export const QR_HOST = 'aweme.snssdk.com'
export const IM_HOST = 'api5-social-m-jj.amemv.com'

/**
 * Android App UA：语言必须跟随画像——真机手机是 zh_CN，模拟器平板是 zh_CN_#Hans，
 * 两边抓包都只在自己那套语言下走通。
 */
export function ua (dev: Dev): string {
  const lang = dev.pad ? 'zh_CN_#Hans' : 'zh_CN'
  return `com.ss.android.ugc.aweme/${dev.manifestVersionCode} (Linux; U; Android ${dev.osVersion}; ${lang}; ${dev.deviceType}; Build/${dev.build}; Cronet/TTNetVersion:295fdb87 2026-08-31 QuicVersion:462f352c 2026-08-31)`
}

/** 面板参数：40.5.0 的 account/info 与扫码登录都带，缺了服务端按非端上客户端回 7 */
const PANEL: Array<[string, string | number]> = [
  ['sec_sdk_version', 67765248],
  ['ttnet_sdk_version', '4.2.301.9-douyin'],
  ['auth_sdk_version', '4.7.7-rc.23'],
  ['account_app_language', 'zh'],
  ['verify_sdk_version', '4.2.1.cn'],
  ['multi_login', 1],
  ['account_sdk_source', 'app'],
  ['passport_support_flow', 'choose_account,captcha,real_name_check,verify'],
]

/** passport 登录类接口公共 query（真机 44 项，顺序按抓包） */
export function passportQuery (dev: Dev, ids: Partial<Ids>, extra: Record<string, string | number> = {}): URLSearchParams {
  const q = new URLSearchParams()
  const base: Array<[string, string | number]> = [
    ['passport-sdk-version', 60755],
    ['request_from_account_sdk', 1],
    ['is_from_ttaccountsdk', 1],
    ['language', 'zh'],
    ['aid', dev.aid],
    ['app_name', dev.appName],
    ['version_code', dev.versionCode],
    ['version_name', dev.versionName],
    ['manifest_version_code', dev.manifestVersionCode],
    ['update_version_code', dev.updateVersionCode],
    ['device_platform', dev.devicePlatform],
    ['os', dev.os],
    ['os_api', dev.osApi],
    ['os_version', dev.osVersion],
    ['ssmix', dev.ssmix],
    ['channel', dev.channel],
    ['ac', dev.ac],
    ['mcc_mnc', dev.mccMnc],
    ['resolution', dev.resolution],
    ['dpi', dev.dpi],
    ['device_type', dev.deviceType],
    ['device_brand', dev.deviceBrand],
    ['cpu_support64', dev.cpuSupport64],
    ['host_abi', dev.hostAbi],
    ['package', dev.packageName],
    ['appTheme', dev.appTheme],
    // 40.5.0 真机 send_code 的端上标准字段：缺项会让服务端按旧版/非端上客户端处理，直接回 7
    ['cronet_version', '295fdb87_2026-08-31'],
    ['ttnet_version', '4.2.301.9-douyin'],
    ['last_deeplink_update_version_code', 0],
    ['is_guest_mode', 0],
    ['app_type', 'normal'],
    ['minor_status', 0],
    ['is_preinstall', 0],
    ['need_personal_recommend', 1],
    ['is_android_pad', dev.pad ? 1 : 0],
    ['is_pad_landscape', dev.pad ? 1 : 0],
    ['is_android_fold', 0],
    ['use_store_region_cookie', 1],
  ]
  for (const [k, v] of base) q.append(k, String(v))
  q.set('first_launch_timestamp', String(BOOT_TS))
  idQuery(q, ids)
  for (const [k, v] of Object.entries(extra)) q.set(k, String(v))
  return q
}

/** IM / 通用 API 公共 query（缺字段或身份不一致会返回 3105） */
export function socialQuery (dev: Dev, ids: Partial<Ids>, extra: Record<string, string | number> = {}): URLSearchParams {
  const q = new URLSearchParams()
  const base: Array<[string, string | number]> = [
    ['ac', dev.ac],
    ['channel', dev.channel],
    ['aid', dev.aid],
    ['app_name', dev.appName],
    ['version_code', dev.versionCode],
    ['version_name', dev.versionName],
    ['device_platform', dev.devicePlatform],
    ['os', dev.os],
    ['ssmix', dev.ssmix],
    ['device_type', dev.deviceType],
    ['device_brand', dev.deviceBrand],
    ['language', 'zh'],
    ['os_api', dev.osApi],
    ['os_version', dev.osVersion],
    ['manifest_version_code', dev.manifestVersionCode],
    ['resolution', dev.resolution],
    ['dpi', dev.dpi],
    ['update_version_code', dev.updateVersionCode],
    ['package', dev.packageName],
    ['mcc_mnc', dev.mccMnc],
    ['first_launch_timestamp', BOOT_TS],
    ['last_deeplink_update_version_code', 0],
    ['cpu_support64', dev.cpuSupport64],
    ['host_abi', dev.hostAbi],
    ['is_guest_mode', 0],
    ['app_type', 'normal'],
    ['minor_status', 0],
    ['appTheme', dev.appTheme],
    ['is_preinstall', 0],
    ['need_personal_recommend', 1],
    ['is_android_pad', dev.pad ? 1 : 0],
    ['is_pad_landscape', dev.pad ? 1 : 0],
    ['is_android_fold', 0],
  ]
  for (const [k, v] of base) if (String(v) !== '') q.append(k, String(v))
  idQuery(q, ids)
  for (const [k, v] of Object.entries(extra)) q.set(k, String(v))
  return q
}

function idQuery (q: URLSearchParams, ids: Partial<Ids>): void {
  const pairs: Array<[string, string | undefined]> = [
    ['device_id', ids.device_id],
    ['iid', ids.iid],
    ['cdid', ids.cdid],
    ['klink_egdi', ids.klink_egdi],
  ]
  for (const [k, v] of pairs) if (v) q.append(k, v)
}

/** 面板参数在真机报文里紧跟 is_from_ttaccountsdk，位置与顺序都照抄 */
export function panelQuery (q: URLSearchParams, scene = 'normal'): URLSearchParams {
  const out = new URLSearchParams()
  let done = false
  for (const [k, v] of q) {
    out.append(k, v)
    if (!done && k === 'is_from_ttaccountsdk') {
      for (const [pk, pv] of PANEL) out.append(pk, String(pv))
      done = true
    }
  }
  out.append('is_from_iesaccountsaas', '1')
  out.append('scene', scene)
  return out
}

export interface Time {
  /** 秒 */
  ts?: number
  /** 毫秒 */
  rticket?: number
}

export function nowTime (): Required<Time> {
  const ms = Date.now()
  return { ts: Math.floor(ms / 1000), rticket: ms }
}

/** 重写动态时间参数，避免重复 */
export function buildUrl (host: string, path: string, params: URLSearchParams, t: Time = {}): string {
  const q = new URLSearchParams(params)
  for (const k of ['_rticket', 'ts']) q.delete(k)
  const { ts, rticket } = { ...nowTime(), ...t }
  q.append('_rticket', String(rticket))
  q.append('ts', String(ts))
  return `https://${host}${path}?${q.toString()}`
}
