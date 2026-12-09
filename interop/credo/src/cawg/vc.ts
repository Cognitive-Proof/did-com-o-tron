// W3C Data Integrity `eddsa-jcs-2022` proofs on JSON credentials, as
// consent-a-tron makes them: hashData = SHA-256(JCS(proofConfig)) ||
// SHA-256(JCS(unsecured document)), signed with the did:key's Ed25519 key.
import { b64, didKeyPublic, type Ed25519Key, fromB64, base58, fromBase58, jcs, sha256, verifyEd25519 } from './codec.js'

type Json = Record<string, unknown>

const unsecured = (doc: Json) => {
  const { proof: _proof, ...rest } = doc
  return rest
}

function hashData(doc: Json, proof: Json) {
  const { proofValue: _value, ...config } = proof
  if (doc['@context'] !== undefined) config['@context'] = doc['@context']
  const plain = unsecured(doc)
  return new Uint8Array([...sha256(jcs(config)), ...sha256(jcs(plain))])
}

/** Adds an `eddsa-jcs-2022` proof by `key` to the credential's proof set. */
export function addProof(doc: Json, key: Ed25519Key, created = new Date().toISOString().replace(/\.\d+Z$/, 'Z')): Json {
  const proof: Json = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created,
    verificationMethod: key.kid,
    proofPurpose: 'assertionMethod',
  }
  proof.proofValue = `z${base58(key.sign(hashData(doc, proof)))}`
  const existing = doc.proof === undefined ? [] : Array.isArray(doc.proof) ? doc.proof : [doc.proof]
  return { ...doc, proof: [...existing, proof] }
}

export interface ProofResult {
  verificationMethod: string
  valid: boolean
}

/** Verifies every proof in the credential's proof set. */
export function verifyProofs(doc: Json): ProofResult[] {
  const proofs = doc.proof === undefined ? [] : Array.isArray(doc.proof) ? doc.proof : [doc.proof]
  return (proofs as Json[]).map((p) => {
    const verificationMethod = String(p.verificationMethod ?? '')
    try {
      if (p.cryptosuite !== 'eddsa-jcs-2022' || p.proofPurpose !== 'assertionMethod') return { verificationMethod, valid: false }
      const value = String(p.proofValue ?? '')
      if (!value.startsWith('z')) return { verificationMethod, valid: false }
      const valid = verifyEd25519(didKeyPublic(verificationMethod), hashData(doc, p), fromBase58(value.slice(1)))
      return { verificationMethod, valid }
    } catch {
      return { verificationMethod, valid: false }
    }
  })
}

/** base64(SHA-256(salt || JCS(agreement))), consent-a-tron's privateTermsDigest. */
export const privateTermsDigest = (saltB64: string, agreement: unknown) => b64(sha256(fromB64(saltB64), jcs(agreement)))

export const didOfVm = (vm: string) => vm.split('#')[0]
