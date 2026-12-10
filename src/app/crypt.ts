/** passport 请求体加密信封（native ttEncrypt）：74 63 05 10 + 32B keyStream + AES-128-CBC 密文 */
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto'

const HEAD = Buffer.from([0x74, 0x63, 0x05, 0x10, 0, 0])

const ORD = Buffer.from(
  '4dd4c2e6b83162090e52b3c7a6733ba41cb2462b829ab58a196b39db57177524f49baf7f08e8d68d26a72e37c1a95a2f1f05a51892aef2949732b62a38aadd58',
  'hex',
)

/** native 用 srand(time(0)) 生成 keyStream，服务端可按请求秒级时间戳复现校验，随机数会被判设备不可信 */
function keyStream (ms: number): Buffer {
  const s = new Int32Array(376)
  const seed = Math.floor(ms / 1000) || 1
  s[0] = seed
  for (let i = 1; i < 31; i++) {
    const hi = Math.floor(s[i - 1] / 127773)
    const lo = s[i - 1] % 127773
    let w = 16807 * lo - 2836 * hi
    if (w < 0) w += 2147483647
    s[i] = w
  }
  for (let i = 31; i < 34; i++) s[i] = s[i - 31]
  for (let i = 34; i < 344; i++) s[i] = (s[i - 31] + s[i - 3]) | 0
  const out = Buffer.alloc(32)
  // 344 之前的 310 次输出是 glibc 的预热，native 同样丢弃
  for (let i = 344; i < 376; i++) {
    s[i] = (s[i - 31] + s[i - 3]) | 0
    out[i - 344] = (s[i] >>> 1) & 0xff
  }
  return out
}

/** AES key = SHA512(SHA512(keyStream) + ORD)[0:16]，IV = 同结果 [16:32] */
function derive (keyStream: Buffer): { key: Buffer; iv: Buffer } {
  const s = createHash('sha512').update(keyStream).digest()
  const d = createHash('sha512').update(Buffer.concat([s, ORD])).digest()
  return { key: d.subarray(0, 16), iv: d.subarray(16, 32) }
}

/** ms 要与请求头/_gen_time 同秒，否则 keyStream 与时间戳对不上 */
export function ttEncrypt (payload: string | Buffer, ms = Date.now()): Buffer {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8')
  const ks = keyStream(ms)
  const { key, iv } = derive(ks)
  const c = createCipheriv('aes-128-cbc', key, iv)
  const digest = createHash('sha512').update(body).digest()
  const ct = Buffer.concat([c.update(Buffer.concat([digest, body])), c.final()])
  return Buffer.concat([HEAD, ks, ct])
}

/** 返回去掉 SHA512 摘要后的明文 */
export function ttDecrypt (blob: Buffer): Buffer {
  if (blob.subarray(0, 4).toString('hex') !== '74630510') throw new Error('not ttEncrypt blob')
  const { key, iv } = derive(blob.subarray(6, 38))
  const d = createDecipheriv('aes-128-cbc', key, iv)
  const pt = Buffer.concat([d.update(blob.subarray(38)), d.final()])
  return pt.subarray(64)
}
