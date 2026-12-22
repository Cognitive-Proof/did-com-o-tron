// What a wallet checks before it signs a CAWG `cawg.x509.cose` identity
// assertion: the COSE Sig_structure ["Signature1", protected, external_aad,
// payload] and the CBOR signer_payload inside it (protocol spec, sign-request),
// and, on `ack`, the finished assertion against what it signed (identity
// assertion profile, "Wallet confirmation").
import { decode, Tag } from 'cbor-x'

const ALG = 1
const X5CHAIN = 33
const ALG_EDDSA = -8
const SIGNER_PAYLOAD_FIELDS = ['referenced_assertions', 'sig_type', 'role']
const UNPROTECTED_ALLOWED = ['sigTst', 'sigTst2']

export interface SignerPayloadInfo {
  sigType: string
  referenced: string[]
  x5chain?: Uint8Array[]
  alg?: number
  roles: string[]
  /** signer_payload fields beyond the ones the profile writes (e.g. expected_*). */
  extraFields: string[]
  /** The protected header, as signed. */
  protected: Uint8Array
  /** The decoded signer_payload. */
  payload: unknown
}

const isHardBinding = (label: string) => label.startsWith('c2pa.hash.')

const field = (map: unknown, name: string | number): unknown => {
  if (map instanceof Map) return map.get(name)
  if (map && typeof map === 'object') return (map as Record<string, unknown>)[String(name)]
  return undefined
}

const keys = (map: unknown): string[] =>
  map instanceof Map ? [...map.keys()].map(String) : map && typeof map === 'object' ? Object.keys(map) : []

export function decodeSigStructure(toBeSigned: Uint8Array): SignerPayloadInfo {
  const parts = decode(toBeSigned) as unknown[]
  if (!Array.isArray(parts) || parts.length !== 4 || parts[0] !== 'Signature1') throw new Error('not a COSE Signature1 Sig_structure')
  const protectedBytes = parts[1] as Uint8Array
  let x5chain: Uint8Array[] | undefined
  let alg: number | undefined
  if (protectedBytes?.length) {
    const header = decode(protectedBytes)
    const chain = field(header, X5CHAIN)
    if (chain instanceof Uint8Array) x5chain = [chain]
    else if (Array.isArray(chain)) x5chain = chain as Uint8Array[]
    const a = field(header, ALG)
    if (typeof a === 'number') alg = a
  }
  const payload = decode(parts[3] as Uint8Array)
  const sigType = field(payload, 'sig_type')
  const refs = field(payload, 'referenced_assertions')
  if (typeof sigType !== 'string' || !Array.isArray(refs)) throw new Error('signer_payload is missing sig_type or referenced_assertions')
  const referenced = refs.map((r) => {
    const url = String(field(r, 'url') ?? '')
    const i = url.lastIndexOf('c2pa.assertions/')
    if (i < 0) throw new Error(`unexpected assertion url ${url}`)
    return url.slice(i + 'c2pa.assertions/'.length)
  })
  const role = field(payload, 'role')
  if (role !== undefined && (!Array.isArray(role) || !role.every((r) => typeof r === 'string'))) throw new Error('signer_payload role is not a list of text')
  const roles = (role as string[] | undefined) ?? []
  const extraFields = keys(payload).filter((k) => !SIGNER_PAYLOAD_FIELDS.includes(k))
  return { sigType, referenced, x5chain, alg, roles, extraFields, protected: protectedBytes ?? new Uint8Array(), payload }
}

/** sig_type is cawg.x509.cose and alg EdDSA; references are exactly the
 *  announced labels plus the hard binding, each once; role is the requested
 *  roles; no other signer_payload fields; a protected x5chain is this
 *  wallet's certificate. */
export function checkSigStructure(info: SignerPayloadInfo, announced: string[], roles: string[], ownLeaf: Uint8Array) {
  if (info.sigType !== 'cawg.x509.cose') throw new Error(`unexpected sig_type ${info.sigType}`)
  if (info.alg !== ALG_EDDSA) throw new Error(`the protected header's alg is ${info.alg}, not EdDSA (-8)`)
  if (info.extraFields.length) throw new Error(`signer_payload has fields this wallet can't show: ${info.extraFields.join(', ')}`)
  const dup = info.referenced.find((l, i) => info.referenced.indexOf(l) !== i)
  if (dup) throw new Error(`${dup} is referenced more than once`)
  const referenced = info.referenced.filter((l) => !isHardBinding(l)).sort()
  const expected = [...new Set(announced.filter((l) => !isHardBinding(l)))].sort()
  if (referenced.join() !== expected.join()) throw new Error(`referenced assertions ${referenced} do not match the announced ${expected}`)
  if (!info.referenced.some(isHardBinding)) throw new Error('no hard-binding assertion is referenced')
  if ([...info.roles].sort().join() !== [...roles].sort().join()) {
    throw new Error(`signer_payload role [${info.roles}] is not the requested [${roles}]`)
  }
  if (info.x5chain && Buffer.compare(Buffer.from(info.x5chain[0]), Buffer.from(ownLeaf)) !== 0) {
    throw new Error("x5chain in the protected header is not this wallet's certificate")
  }
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i])

/** Structural equality; maps compare by content, whatever their key order. */
export function sameCbor(a: unknown, b: unknown): boolean {
  if (a instanceof Uint8Array || b instanceof Uint8Array) return a instanceof Uint8Array && b instanceof Uint8Array && sameBytes(a, b)
  if (Array.isArray(a) || Array.isArray(b)) return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => sameCbor(x, b[i]))
  if (a instanceof Tag || b instanceof Tag) return a instanceof Tag && b instanceof Tag && a.tag === b.tag && sameCbor(a.value, b.value)
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    const [ka, kb] = [keys(a).sort(), keys(b).sort()]
    return ka.join('\0') === kb.join('\0') && ka.every((k) => sameCbor(field(a, k) ?? field(a, Number(k)), field(b, k) ?? field(b, Number(k))))
  }
  return a === b
}

/** Checks the identity assertion returned in `ack` against the Sig_structure
 *  this wallet signed and the signature it returned. Throws with the reason. */
export function confirmIdentityAssertion(assertion: Uint8Array, signed: SignerPayloadInfo, signature: Uint8Array) {
  const value = decode(assertion) as unknown
  const extra = keys(value).filter((k) => !['signer_payload', 'signature', 'pad1', 'pad2'].includes(k))
  if (extra.length) throw new Error(`unexpected identity assertion fields ${extra.join(', ')}`)
  if (!sameCbor(field(value, 'signer_payload'), signed.payload)) throw new Error('the signer_payload in the manifest is not the one this wallet signed')

  const cose = field(value, 'signature')
  if (!(cose instanceof Uint8Array)) throw new Error('the identity assertion has no signature')
  // Tag 18 (one byte, 0xd2) is stripped here rather than decoded: other code in
  // the process (Credo's mdoc support) registers its own cbor-x decoder for it.
  if (cose[0] !== 0xd2) throw new Error('signature is not a tagged COSE_Sign1')
  const parts = decode(cose.subarray(1)) as unknown
  if (!Array.isArray(parts) || parts.length !== 4) throw new Error('signature is not a COSE_Sign1')
  const [prot, unprot, payload, sig] = parts as [unknown, unknown, unknown, unknown]
  if (!(prot instanceof Uint8Array) || !sameBytes(prot, signed.protected)) throw new Error('the COSE protected header is not the one this wallet signed')
  const unexpected = keys(unprot).filter((k) => !UNPROTECTED_ALLOWED.includes(k))
  if (unexpected.length) throw new Error(`unexpected unprotected COSE headers ${unexpected.join(', ')}`)
  if (payload !== null && payload !== undefined) throw new Error('the COSE payload is not detached')
  if (!(sig instanceof Uint8Array) || !sameBytes(sig, signature)) throw new Error('the COSE signature is not the one this wallet returned')

  for (const pad of ['pad1', 'pad2']) {
    const p = field(value, pad)
    if (p === undefined && pad === 'pad2') continue
    if (!(p instanceof Uint8Array) || !p.every((x) => x === 0)) throw new Error(`${pad} is missing or not all zeros`)
  }
}
