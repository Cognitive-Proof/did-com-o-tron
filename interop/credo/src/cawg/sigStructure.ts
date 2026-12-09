// What a wallet checks before it signs a CAWG `cawg.x509.cose` identity
// assertion: the COSE Sig_structure ["Signature1", protected, external_aad,
// payload] and the CBOR signer_payload inside it (protocol spec, sign-request).
import { decode } from 'cbor-x'

const X5CHAIN = 33

export interface SignerPayloadInfo {
  sigType: string
  referenced: string[]
  x5chain?: Uint8Array[]
}

const isHardBinding = (label: string) => label.startsWith('c2pa.hash.')

const field = (map: unknown, name: string | number): unknown => {
  if (map instanceof Map) return map.get(name)
  if (map && typeof map === 'object') return (map as Record<string, unknown>)[String(name)]
  return undefined
}

export function decodeSigStructure(toBeSigned: Uint8Array): SignerPayloadInfo {
  const parts = decode(toBeSigned) as unknown[]
  if (!Array.isArray(parts) || parts.length !== 4 || parts[0] !== 'Signature1') throw new Error('not a COSE Signature1 Sig_structure')
  const protectedBytes = parts[1] as Uint8Array
  let x5chain: Uint8Array[] | undefined
  if (protectedBytes?.length) {
    const chain = field(decode(protectedBytes), X5CHAIN)
    if (chain instanceof Uint8Array) x5chain = [chain]
    else if (Array.isArray(chain)) x5chain = chain as Uint8Array[]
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
  return { sigType, referenced, x5chain }
}

/** sig_type is cawg.x509.cose; references are exactly the announced labels
 *  plus hard binding; a protected x5chain is this wallet's certificate. */
export function checkSigStructure(info: SignerPayloadInfo, announced: string[], ownLeaf: Uint8Array) {
  if (info.sigType !== 'cawg.x509.cose') throw new Error(`unexpected sig_type ${info.sigType}`)
  const referenced = [...new Set(info.referenced.filter((l) => !isHardBinding(l)))].sort()
  const expected = [...new Set(announced.filter((l) => !isHardBinding(l)))].sort()
  if (referenced.join() !== expected.join()) throw new Error(`referenced assertions ${referenced} do not match the announced ${expected}`)
  if (!info.referenced.some(isHardBinding)) throw new Error('no hard-binding assertion is referenced')
  if (info.x5chain && Buffer.compare(Buffer.from(info.x5chain[0]), Buffer.from(ownLeaf)) !== 0) {
    throw new Error("x5chain in the protected header is not this wallet's certificate")
  }
}
