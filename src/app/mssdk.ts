/** mssdk 设备画像上报：body 由 libmetasec_ml.so 内部组包加密，ri/report 信封已被服务端验证接受 */
import { gzipSync } from 'node:zlib'
import { createHash, randomUUID } from 'node:crypto'
import { boot, regCert } from './api.js'
import { Auth } from './auth.js'
import { DEV } from './conf.js'
import { ttEncrypt } from './crypt.js'
import { proof } from './dtrait.js'
import { regHead } from './guard.js'
import { request } from './http.js'
import { strip, type HeaderPair } from './sign/index.js'
import { applogQuery } from './behavior.js'
import { msBody, soSign, swordPack, type SoIds } from './so/index.js'
import { ua } from './conf.js'
import { createLog } from '../session/log.js'
import type { Ids } from './types.js'

const log = createLog({ tag: 'mssdk' })

/** lc_id/sdk_ver 是 mssdk-ml 的固定分配值（真机 query 同款），mode 区分 ri/report=3 与 sdi/get_token=2 */
function msQuery (ids: Ids, mode: number, ts: number): string {
  const p = new URLSearchParams({
    lc_id: '1588093228',
    platform: 'android',
    device_platform: 'android',
    sdk_ver: 'v04.10.04-ml-android',
    sdk_ver_code: '67765248',
    app_ver: DEV.versionName,
    version_code: String(DEV.manifestVersionCode),
    aid: String(DEV.aid),
    sdkid: '',
    subaid: '',
    iid: ids.iid,
    did: ids.device_id,
    device_id: ids.device_id,
    bd_did: '',
    client_type: 'inhouse',
    region_type: 'ml',
    mode: String(mode),
    full_update_version_code: String(DEV.updateVersionCode),
    ts: String(ts),
  })
  return p.toString()
}

/** mssdk 请求头：与 passport 域不同，UA 固定 ByteDance-MSSDK 且不带 ticket-guard 三件套 */
function msHeaders (ids: Ids, body: Uint8Array, url: string): Array<[string, string]> {
  const id = randomUUID().replace(/-/g, '')
  const sig = soSign(url, body, { deviceId: ids.device_id, installId: ids.iid })
  return [
    ['content-type', 'application/octet-stream'],
    ['user-agent', 'ByteDance-MSSDK'],
    ['x-tt-request-tag', 't=1;n=1;s=0;p=0'],
    ['sdk-version', '2'],
    ['passport-sdk-settings', 'device_transfer_s_0,device_transfer_ab_0'],
    ['passport-sdk-version', '60755'],
    ['x-vc-bdturing-sdk-version', '4.2.1.cn'],
    ['x-ss-dp', String(DEV.aid)],
    ['x-tt-trace-id', `00-${id}-${id.slice(0, 16)}-01`],
    ['accept-encoding', 'gzip, deflate, br'],
    ['cookie', 'sessionid='],
    ...Object.entries(sig),
  ]
}

/** 组包 → 签名 → POST；sdi/get_token 当前会因采集数据稀薄被拒（resp 内 18 07），ri/report 已被接受 */
async function msSend (ids: Ids, mode: number, host: string, path: string): Promise<string> {
  const so: SoIds = { deviceId: ids.device_id, installId: ids.iid }
  const ts = Math.floor(Date.now() / 1000)
  const url = `https://${host}${path}?${msQuery(ids, mode, ts)}`
  const body = msBody(so, mode, url, ts)
  const res = await request({ url, method: 'POST', headers: msHeaders(ids, body, url), body, timeoutMs: 30000 })
  const resp = Buffer.from(res.body.slice(0, 24)).toString('base64')
  log.info(`${path} status=${res.status} body=${body.length}B resp=${resp}`)
  return resp
}

/** 设备注册后的画像包上报（真机 send_code 前必发）；失败吞掉不影响注册结果 */
export async function msReport (ids: Ids): Promise<void> {
  try {
    await msSend(ids, 3, 'mssdk3-normal-lf.zijieapi.com', '/ri/report')
  } catch (e) {
    // 画像包只是时序补全，不阻断
    log.warn(`ri/report 失败：${e instanceof Error ? e.message.slice(0, 120) : String(e)}`)
  }
}

/**
 * 设备统计上报（真机 send_code 前的最后时序步）：两段式。
 * 首包 fetch_config 握手，服务端回 ok+data+version 后才发二次包（encrypted_dtrait +
 * 五采集器 data，version 用服务端下发的值）。双层 Sword：内层 header/data 各自
 * clientPackedBase64 成串，外层整体再加密；信封与 device_register 同款
 * ttEncrypt(gzip(...))。log.snssdk.com 域强制 ticket-guard 三件套（形态取自真机抓包）。
 */
export async function statsCollect (ids: Ids): Promise<void> {
  try {
    // log.snssdk.com 与注册域相同，三件套必带且 client-cert 必须是服务端签发（绑定 device_id）
    const auth = new Auth(ids.cookie)
    const sec = await boot(auth, DEV, ids)
    if (!sec) { log.warn('stats_collect 跳过：无 sec-ts'); return }
    await regCert({ auth, dev: DEV, ids, path: '/passport/ticket_guard/get_client_cert/', guard: false })
    const region = /store-region=([^;]+)/.exec(ids.cookie ?? '')?.[1] ?? ''
    const post = async (packed: string, ms: number): Promise<Record<string, unknown>> => {
      const body = ttEncrypt(gzipSync(Buffer.from(swordPack(packed, ids.device_id), 'utf8')), ms)
      // 真机 URL：req_id 打头 + applog 公共参数 + md=0（形态见 behavior-req.txt 抓包）
      const q = [['req_id', randomUUID()], ...applogQuery(ids, ms), ['md', '0']]
        .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&')
      const url = `https://log.snssdk.com/service/3/device_sdk/stats_collect/?${q}`
      const headers: HeaderPair[] = [
        ['content-type', 'application/octet-stream;tt-data=a'],
        ['log-encode-type', 'gzip'],
        ['x-tt-request-tag', 't=0;n=0;s=0;p=0'],
        ['x-tt-dt', ids.device_token ?? ''],
        ['sdk-version', '2'],
        ...regHead(ids, sec, auth.cert ? Buffer.from(auth.cert, 'utf8').toString('base64') : undefined),
        ['passport-sdk-settings', 'device_transfer_s_0,device_transfer_ab_0'],
        ['passport-sdk-version', '60755'],
        ['x-vc-bdturing-sdk-version', '4.2.1.cn'],
        ['x-ss-stub', createHash('md5').update(body).digest('hex').toUpperCase()],
        ['user-agent', ua(DEV)],
        ['accept-encoding', 'gzip, deflate, br'],
        ['cookie', ids.cookie ?? ''],
      ]
      if (region) headers.push(['x-tt-store-region', region], ['x-tt-store-region-src', 'did'])
      const sig = soSign(url, new Uint8Array(body), { deviceId: ids.device_id, installId: ids.iid })
      const res = await request({
        url,
        method: 'POST',
        headers: strip([...headers, ...Object.entries(sig)] as HeaderPair[]),
        body,
        timeoutMs: 30000,
      })
      return (res.json ?? {}) as Record<string, unknown>
    }

    // 首包：fetch_config 握手（真机 C112209qQ，header 含 aid/os/品牌机型六键）
    const ms = Date.now()
    const first = await post(swordPack(JSON.stringify({
      fetch_config: true,
      client_time: Math.floor(ms / 1000),
      header: swordPack(JSON.stringify({
        aid: DEV.aid,
        os: 'android',
        os_version: DEV.osVersion,
        device_brand: DEV.deviceBrand,
        device_type: DEV.deviceType,
        device_platform: 'android',
      })),
    })), ms)
    log.info(`stats_collect#1 resp=${JSON.stringify(first).slice(0, 160)}`)
    if (first.message !== 'ok') return

    // 二次包：加密设备证明 + 采集器。native 桥取不到的值真机也是空串（不经 Sword）；
    // d_b0 是开机时间毫秒（同一开机周期内恒定，按 device_id 派生保证稳定）
    const ms2 = Date.now()
    const boot2 = ms2 - 2 * 3600_000 - (Number(BigInt(`0x${(ids.device_id || '0').slice(-8)}`) % 21600000n))
    const item = (v: string): string => (v === '' ? '' : swordPack(v, ids.device_id))
    const second = await post(swordPack(JSON.stringify({
      header: swordPack(JSON.stringify({
        encrypted_dtrait: proof(ids, ms2),
        device_type: DEV.deviceType,
        device_platform: 'android',
      })),
      client_time: Math.floor(ms2 / 1000),
      data: {
        d_i0: item(''),
        d_a0: item(''),
        d_r0: item(''),
        d_b0: item(String(boot2)),
        d_m0: item(''),
      },
      version: String(first.version ?? ''),
    })), ms2)
    log.info(`stats_collect#2 resp=${JSON.stringify(second).slice(0, 160)}`)
  } catch (e) {
    log.warn(`stats_collect 失败：${e instanceof Error ? e.message.slice(0, 120) : String(e)}`)
  }
}
