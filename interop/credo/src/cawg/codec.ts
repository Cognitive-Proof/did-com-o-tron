// Encodings shared by the CAWG Sign-off pieces: base64url, base58btc, JCS,
// SHA-256, Ed25519 keys and did:key.
import { createHash, createPrivateKey, createPublicKey, type KeyObject, sign, verify } from 'node:crypto'

import canonicalizeModule from 'canonicalize'

const canonicalize = canonicalizeModule as unknown as (value: unknown) => string | undefined

export const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')
export const fromB64url = (s: string) => new Uint8Array(Buffer.from(s, 'base64url'))
export const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64')
export const fromB64 = (s: string) => new Uint8Array(Buffer.from(s, 'base64'))

/** RFC 8785 JSON Canonicalization Scheme, as bytes. */
export function jcs(value: unknown): Uint8Array {
  const text = canonicalize(value)
  if (text === undefined) throw new Error('JCS: value is not JSON')
  return new TextEncoder().encode(text)
}

export const sha256 = (...parts: Uint8Array[]) => {
  const h = createHash('sha256')
  for (const p of parts) h.update(p)
  return new Uint8Array(h.digest())
}

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

export function base58(bytes: Uint8Array): string {
  let n = BigInt('0x' + (Buffer.from(bytes).toString('hex') || '0'))
  let out = ''
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out
    n /= 58n
  }
  for (const b of bytes) {
    if (b !== 0) break
    out = '1' + out
  }
  return out
}

export function fromBase58(s: string): Uint8Array {
  let n = 0n
  for (const c of s) {
    const i = ALPHABET.indexOf(c)
    if (i < 0) throw new Error('not base58')
    n = n * 58n + BigInt(i)
  }
  const hex = n.toString(16)
  const body = n === 0n ? [] : Buffer.from(hex.length % 2 ? '0' + hex : hex, 'hex')
  const zeros = s.length - s.replace(/^1+/, '').length
  return new Uint8Array([...new Array(zeros).fill(0), ...body])
}

const ED25519_PUB = [0xed, 0x01]

/** An Ed25519 key: its did:key and how to sign with it. */
export class Ed25519Key {
  readonly publicKey: Uint8Array
  readonly didKey: string

  private constructor(private readonly key: KeyObject) {
    this.publicKey = fromB64url(createPublicKey(key).export({ format: 'jwk' }).x as string)
    this.didKey = didKeyOf(this.publicKey)
  }

  static fromPem(pem: string) {
    return new Ed25519Key(createPrivateKey(pem))
  }

  /** The did:key verification method, `did:key:z6Mk…#z6Mk…`. */
  get kid() {
    return `${this.didKey}#${this.didKey.slice('did:key:'.length)}`
  }

  sign(data: Uint8Array) {
    return new Uint8Array(sign(null, data, this.key))
  }
}

export const didKeyOf = (publicKey: Uint8Array) => `did:key:z${base58(new Uint8Array([...ED25519_PUB, ...publicKey]))}`

/** The Ed25519 public key of a did:key or its verification method. */
export function didKeyPublic(didOrKid: string): Uint8Array {
  const id = didOrKid.split('#')[0]
  if (!id.startsWith('did:key:z')) throw new Error(`${didOrKid} is not a did:key`)
  const bytes = fromBase58(id.slice('did:key:z'.length))
  if (bytes[0] !== 0xed || bytes[1] !== 0x01 || bytes.length !== 34) throw new Error(`${didOrKid} is not an Ed25519 did:key`)
  return bytes.slice(2)
}

export function verifyEd25519(publicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): boolean {
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: b64url(publicKey) }, format: 'jwk' })
  return verify(null, data, key, signature)
}
