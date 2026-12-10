/** x-medusa 真机同源签名：设备注册/激活必须解释执行 libmetasec_ml.so，纯算会被风控判 device_id=0 */
import { join } from 'node:path'
import { findAsset } from '../../asset.js'
import { SoSigner } from './signer.js'
export { swordPack } from './sword.js'

/** 找不到资源时留空，等到真正签名再报错，避免仅导入即崩 */
const root = findAsset('libmetasec_ml.so')

export interface SoIds {
  deviceId?: string
  installId?: string
}

const soPath = root ? join(root, 'libmetasec_ml.so') : ''
const libDir = root ? join(root, 'lib64') : ''
/** 同一设备身份复用已预热的实例：冷启动约 1s，预热后每次签名约 0.25s */
const pool = new Map<string, SoSigner>()

function signerOf (ids: SoIds, ts: number): SoSigner {
  if (!soPath) throw new Error('找不到 assets/libmetasec_ml.so')
  const key = `${ids.deviceId ?? ''}|${ids.installId ?? ''}`
  const cached = pool.get(key)
  if (cached) return cached
  const signer = new SoSigner({
    cold: { soPath, libDir, deviceId: ids.deviceId ?? '', installId: ids.installId ?? '' },
    url: '',
    ts,
  })
  signer.warmUp()
  pool.set(key, signer)
  return signer
}

/** 生成六神签名头（小写键）；ids 为空表示注册前/匿名会话尚无设备身份 */
export function soSign (url: string, body?: Uint8Array, ids: SoIds = {}): Record<string, string> {
  // 签名时间必须与 URL 里的时间戳一致，跨秒会被服务端判重放；
  // captcha 只带 tmp(ms)，没有 ts，要按同一个时刻换算而不是另取当前秒
  const q = new URL(url).searchParams
  const ts = Number(q.get('ts')) || Math.floor((Number(q.get('tmp')) || Date.now()) / 1000)
  const headers = signerOf(ids, ts).signFast(url, body ? { bytes: body } : undefined, ts).headers
  return Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]))
}

/** mssdk 加密 body：注入网络回调 → report → 组包三步必须连续（keep 链），单步会被基线恢复打断 */
export function msBody (ids: SoIds, mode: number, url: string, ts: number): Buffer {
  const s = signerOf(ids, ts)
  const pair = s.makeHandle({ kind: 'objarray', val: [
    s.makeHandle({ kind: 'string', val: 'http_callback' }),
    s.makeHandle({ kind: 'string', val: '0' }),
    s.makeHandle({ kind: 'string', val: 'ws_callback' }),
    s.makeHandle({ kind: 'string', val: '0' }),
  ] })
  s.callFast(83886081, { a2: 1 << 28, obj: pair })
  s.callFast(33554433, { objArg: '', arg: 'live_tes', keep: true })
  const r = s.callFast(0x2000008, { a2: mode, arg: 'live_tes', url, ts, keep: true })
  const o = r.obj
  if (!o || o.kind !== 'objarray') throw new Error('mssdk body 组包失败')
  const v = s.readHandle((o.val as number[])[1])
  if (!v || v.kind !== 'string') throw new Error('mssdk body 组包失败')
  return Buffer.from(String(v.val), 'base64')
}
