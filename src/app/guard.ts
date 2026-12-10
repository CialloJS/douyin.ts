/** ticket-guard v3 设备证明：默认按设备稳定标识确定性派生，仅在显式 DY_TG_PROFILE 时加载外部材料 */
import { createECDH, createHash, createHmac, createPrivateKey, sign } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, isAbsolute, join } from 'node:path'
import type { KeyObject } from 'node:crypto'
import type { Dev, Ids } from './types.js'
import type { HeaderPair } from './sign/index.js'

/** 真机服务端证书序列号；boot 时原样回带，服务端据此选验签证书 */
const SN = '533240336124694022040808462028007165443034493949'
/** 派生证书没有服务端共享的 ecdh 键，扫码确认后 HMAC 必然对不上 */
const HMAC_KEY = Buffer.alloc(32, 7)

interface Key {
  key: KeyObject
  pub: Buffer
}

interface Guard {
  cert: string
  reeKey: string
  tee: KeyObject
  ree: KeyObject
}

interface TgFile {
  ecdh_key?: string
  /** 与 ecdh_key 配对的 REE 私钥：服务端按同一公钥验 ts_sign_ree，另派生一把必然对不上 */
  ree_private_key?: string
  display_os_version?: string
  tee?: { pub_key?: string; private_key_path?: string; server_cert_sn?: string }
}

interface Tg {
  cert: string
  pub: Buffer
  tee: KeyObject
  ree?: Key
  ecdh: Buffer
  sn: string
  os: string
}

const cache = new Map<string, Key>()
let tg: Tg | null | undefined

/** 私钥标量转 P-256 KeyObject；最高位压掉保证落在曲线阶内 */
function keyOf (hex: string): Key {
  const d = Buffer.from(hex, 'hex')
  d[0] &= 0x7f
  const ecdh = createECDH('prime256v1')
  ecdh.setPrivateKey(d)
  const pub = ecdh.getPublicKey()
  const key = createPrivateKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      d: d.toString('base64url'),
      x: pub.subarray(1, 33).toString('base64url'),
      y: pub.subarray(33, 65).toString('base64url'),
    },
    format: 'jwk',
  })
  return { key, pub }
}

/**
 * profile 提供 tee 私钥、其证书公钥与配对 ecdh/ree 材料，几者必须同源：
 * sec-ts 由 boot 现取并缓存，写进 profile 会在过期后让每个请求的 static-sign 失效（服务端判 7）。
 * ree 公钥必须由同一份私钥导出，换成派生密钥会让 req_sign_ree/ts_sign_ree 全部验不过。
 */
function load (): Tg | null {
  if (tg !== undefined) return tg
  tg = null
  // 默认不读真机材料：设备身份按 clientudid 确定性派生，同一台设备每次注册都得到同一套固定公钥；
  // 真机 TEE 私钥只允许显式 DY_TG_PROFILE 指定时加载，避免多台设备共用一份硬件材料被判关联
  const file = process.env.DY_TG_PROFILE
  if (!file || !existsSync(file)) return tg
  const raw = JSON.parse(readFileSync(file, 'utf8')) as TgFile
  const t = raw.tee ?? {}
  const path = t.private_key_path
  if (!t.pub_key || !path) return tg
  const pem = isAbsolute(path) ? path : join(dirname(file), path)
  if (!existsSync(pem)) return tg
  tg = {
    cert: Buffer.from(`pub.${t.pub_key}`, 'utf8').toString('base64'),
    pub: Buffer.from(t.pub_key, 'base64'),
    tee: createPrivateKey(readFileSync(pem)),
    ree: raw.ree_private_key ? keyOf(raw.ree_private_key) : undefined,
    ecdh: Buffer.from(raw.ecdh_key ?? '', 'base64'),
    sn: t.server_cert_sn ?? SN,
    os: raw.display_os_version ?? '',
  }
  return tg
}

function pair (seed: string, tag: string): Key {
  const key = `${tag}:${seed}`
  const hit = cache.get(key)
  if (hit) return hit
  const k = keyOf(createHash('sha256').update(key, 'utf8').digest('hex'))
  cache.set(key, k)
  return k
}

function guard (ids: Ids): Guard {
  const p = load()
  const seed = ids.clientudid || ids.openudid || ids.cdid
  const ree = p?.ree ?? pair(seed, 'ree')
  if (p) return { cert: p.cert, reeKey: ree.pub.toString('base64'), tee: p.tee, ree: ree.key }
  const tee = pair(seed, 'tee')
  return {
    cert: Buffer.from(`pub.${tee.pub.toString('base64')}`, 'utf8').toString('base64'),
    reeKey: ree.pub.toString('base64'),
    tee: tee.key,
    ree: ree.key,
  }
}

/** IM 信封 PASSPORT_CERT_AUTH(4) 的 cert 与 ree 公钥，必须与请求头同源 */
export function zt (ids: Ids): { cert: string; reeKey: string } {
  const g = guard(ids)
  return { cert: g.cert, reeKey: g.reeKey }
}

/**
 * client-data：字段顺序与真机 Gson 序列化一致，服务端按原文验 HMAC 与签名。
 * 时间戳签名必须每次现签：服务端按当次 timestamp 验，复用旧票会回 static-ts-sign=1103。
 */
export function clientData (ids: Ids, path: string, ticket: string, ts: number): string {
  const p = load()
  const tsSign = `ts.1.${sign('sha256', Buffer.from(`ts.1.${ts}`, 'utf8'), {
    key: guard(ids).ree,
    dsaEncoding: 'ieee-p1363',
  }).toString('hex')}`
  const reqSign = createHmac('sha256', p?.ecdh.length === 32 ? p.ecdh : HMAC_KEY)
    .update(`ticket=${ticket}&path=${path}&timestamp=${ts}`)
    .digest('base64')
  return Buffer.from(
    JSON.stringify({
      req_content: 'ticket,path,timestamp',
      timestamp: ts,
      ts_sign: '',
      ts_sign_ree: tsSign,
      req_sign: '',
      req_sign_ree: reqSign,
    }),
    'utf8',
  ).toString('base64')
}

/**
 * 业务请求的 ts 令牌：官方 static-ts-sign = "ts.1." + 64hex（REE 对 "ts.1.<ts>" 的签名）。
 * 尾部还会拼服务端下发令牌，我们换证响应不下发票据，先只发前缀段。
 */
export function tsSign (ids: Ids, ts: number): string {
  return `ts.1.${sign('sha256', Buffer.from(`ts.1.${ts}`, 'utf8'), {
    key: guard(ids).ree,
    dsaEncoding: 'ieee-p1363',
  }).toString('hex')}`
}

/** key-sign 摘要段：HMAC-SHA256(`ticket=<ticket>`)，同样缺服务端下发令牌，先只发 64hex */
export function keySign (ticket: string): string {
  const p = load()
  return createHmac('sha256', p?.ecdh.length === 32 ? p.ecdh : HMAC_KEY)
    .update(`ticket=${ticket}`)
    .digest('hex')
}

/** CSR 必须与请求头 client-cert 同源：服务端签发的证书要覆盖同一把 tee 公钥 */
export function teeOf (ids: Ids): { key: KeyObject; pub: Buffer } {
  const p = load()
  if (p) return { key: p.tee, pub: p.pub }
  const k = pair(ids.clientudid || ids.openudid || ids.cdid, 'tee')
  return { key: k.key, pub: k.pub }
}

/**
 * static-sign：真机先 SHA-256(`sec_ts=<值>`)，再用 TEE 私钥做 SHA256withECDSA（双层哈希）。
 * 已用真机回执 static-sign=0 的签名交叉验证：签的就是这层摘要，签原文会回 1003。
 */
export function staticSign (ids: Ids, sec: string): string {
  const digest = createHash('sha256').update(`sec_ts=${sec}`, 'utf8').digest()
  return sign('sha256', digest, { key: guard(ids).tee }).toString('base64')
}

/** 注册请求只带三件套：服务端借此把公钥绑定到 device_id，后续业务请求才认 static-sign */
export function regHead (ids: Ids, sec: string, cert?: string): HeaderPair[] {
  return [
    ['bd-ticket-guard-client-cert', cert ?? guard(ids).cert],
    ['bd-ticket-guard-static-sign', staticSign(ids, sec)],
    ['bd-ticket-guard-sec-ts', sec],
  ]
}

/**
 * 设备证明公共头：boot 用迭代 3 并追加 client-data，业务请求用迭代 2 并追加 sec-ts。
 * cert 传服务端签发的 PEM（base64）：自签 pub.<公钥> 只是换证前兜底。
 */
export function head (dev: Dev, ids: Ids, iteration: 2 | 3, extra: HeaderPair[] = [], cert?: string, os?: string): HeaderPair[] {
  const g = guard(ids)
  const p = load()
  return [
    ['bd-ticket-guard-version', '3'],
    ['bd-ticket-guard-tee-status', '1'],
    ['bd-ticket-guard-server-cert-sn', p?.sn || SN],
    ['bd-ticket-guard-display-os-version', os ?? (p?.os || dev.romVersion)],
    ['bd-ticket-guard-client-cert', cert ?? g.cert],
    ['bd-ticket-guard-ree-public-key', g.reeKey],
    ['bd-ticket-guard-iteration-version', String(iteration)],
    ...extra,
  ]
}
