/** Sword（libbdsword.so）白盒加密：stats_collect 的 clientPackedBase64 走这里 */
import { join } from 'node:path'
import { findAsset } from '../../asset.js'
import { SoSigner } from './signer.js'

const soPath = (() => {
  const dir = findAsset('libbdsword.so')
  return dir ? join(dir, 'libbdsword.so') : ''
})()

/** Sword 冷启动约 0.5s，按 deviceId 分池（密文里的设备指纹与服务端绑定一致） */
const pool = new Map<string, SoSigner>()

function swordOf (key: string): SoSigner {
  if (!soPath) throw new Error('找不到 assets/libbdsword.so')
  const cached = pool.get(key)
  if (cached) return cached
  const s = new SoSigner({
    cold: { soPath, libDir: join(soPath, '..', 'lib64'), deviceId: key, installId: '', extension: true },
    url: '',
    ts: Math.floor(Date.now() / 1000),
  })
  s.warmUp()
  pool.set(key, s)
  return s
}

/** clientPackedBase64(json) → 密文字符串（真机 stats_collect 的 data 信封） */
export function swordPack (json: string, deviceId = ''): string {
  const s = swordOf(deviceId)
  const bytes = Buffer.from(json, 'utf8')
  const h = s.coldFn('clientPackedBase64', [s.coldEnvAddr, s.coldClassAddr, s.makeBytes(bytes), bytes.length])
  const o = s.readHandle(h)
  if (!o || o.kind !== 'string') throw new Error('Sword clientPackedBase64 失败')
  return String(o.val)
}
