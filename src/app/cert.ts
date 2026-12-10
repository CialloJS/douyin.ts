/** ticket-guard 客户端证书申请：CSR 的公钥必须与请求头 client-cert 同源 */
import { sign } from 'node:crypto'
import type { Ids } from './types.js'
import { teeOf } from './guard.js'

/** DER 长度：短格式 <0x80，长格式按字节数前置 */
function len (n: number): Buffer {
  if (n < 0x80) return Buffer.from([n])
  const a: number[] = []
  for (let v = n; v > 0; v = Math.floor(v / 256)) a.unshift(v & 0xff)
  return Buffer.from([0x80 | a.length, ...a])
}

function tlv (tag: number, body: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), len(body.length), body])
}

function seq (...parts: Buffer[]): Buffer {
  return tlv(0x30, Buffer.concat(parts))
}

function oid (hex: string): Buffer {
  return tlv(0x06, Buffer.from(hex, 'hex'))
}

/** 真机 subject 是四个 RDN 且值为空串，CN 固定 bd-ticket-guard */
function subject (): Buffer {
  const rdn = (id: string, value: string): Buffer =>
    tlv(0x31, seq(oid(id), tlv(0x13, Buffer.from(value, 'utf8'))))
  return seq(
    rdn('550406', ''),
    rdn('55040a', ''),
    rdn('55040b', ''),
    rdn('550403', 'bd-ticket-guard'),
  )
}

/** 扩展照抄真机 CSR 的 BasicConstraints（CA:TRUE）；服务端只提公钥，不解读扩展 */
function attrs (): Buffer {
  const ext = seq(
    oid('551d13'),
    tlv(0x01, Buffer.from([0xff])),
    tlv(0x04, seq(tlv(0x01, Buffer.from([0xff])))),
  )
  return tlv(0xa0, seq(oid('2a864886f70d01090e'), tlv(0x31, seq(ext))))
}

/** 生成 PEM 格式 CSR，签名算法与真机一致（ecdsa-with-SHA256） */
export function csr (ids: Ids): string {
  const { key, pub } = teeOf(ids)
  const info = seq(
    tlv(0x02, Buffer.from([0])),
    subject(),
    seq(
      seq(oid('2a8648ce3d0201'), oid('2a8648ce3d030107')),
      tlv(0x03, Buffer.concat([Buffer.from([0]), pub])),
    ),
    attrs(),
  )
  const sig = sign('sha256', info, { key, dsaEncoding: 'der' })
  const der = seq(info, seq(oid('2a8648ce3d040302')), tlv(0x03, Buffer.concat([Buffer.from([0]), sig])))
  const b64 = der.toString('base64').match(/.{1,64}/g)?.join('\n') ?? ''
  return `-----BEGIN CERTIFICATE REQUEST-----\n${b64}\n-----END CERTIFICATE REQUEST-----\n`
}

/** 申请表单：字段与顺序按真机 get_client_cert 抓包；csr 传 PEM 的 base64，服务端不做 PEM 解析 */
export function certBody (pem: string): string {
  return new URLSearchParams([
    ['is_vcd', '1'],
    ['reg_cookie_opt', 'true'],
    ['sec_sdk_version', '67765248'],
    ['ttnet_sdk_version', '4.2.301.9-douyin'],
    ['auth_sdk_version', '4.7.7-rc.23'],
    ['csr', Buffer.from(pem, 'utf8').toString('base64')],
    ['account_sdk_source', 'app'],
    ['passport_support_flow', 'choose_account,captcha,real_name_check,verify'],
    ['server_data', '1'],
    ['account_app_language', 'zh'],
    ['verify_sdk_version', '4.2.1.cn'],
    ['language', 'zh'],
    ['multi_login', '1'],
  ]).toString()
}
