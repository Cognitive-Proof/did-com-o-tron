// The message proof (protocol spec, "Messages"): a did:key signature over a
// DIDComm v2 plaintext, in a `proof` attachment. The statement names the
// message (id, type, thid, from, to) and the SHA-256 of JCS(body) and of
// JCS(data) of every other attachment; the JWS is compact with a detached
// payload, EdDSA, over JCS(statement).
import type { DidCommV2PlaintextMessage } from '@credo-ts/didcomm'

import { b64url, type Ed25519Key, jcs, sha256 } from './codec.js'

export const PROOF_ID = 'proof'
export const PRIOR_PROOF_ID = 'prior-proof'
export const STATEMENT_TYPE = 'https://cawg.io/protocols/cawg-signoff/1.0/proof'

function statement(msg: DidCommV2PlaintextMessage, statementType: string) {
  const attachments: Record<string, string> = {}
  ;(msg.attachments ?? []).forEach((a, n) => {
    attachments[a.id ?? `#${n}`] = b64url(sha256(jcs(a.data)))
  })
  return {
    type: statementType,
    message: { id: msg.id, type: msg.type, thid: msg.thid ?? null, from: msg.from ?? null, to: msg.to ?? null },
    body_sha256: b64url(sha256(jcs(msg.body ?? {}))),
    attachments_sha256: attachments,
  }
}

/** Adds a proof by `key` to `msg`, whose `from` and `to` must be final. `statementType` is the protocol's proof
 *  type (CAWG Certificate Enrollment has its own). `id` names the attachment: `prior-proof` in a renewal. */
export function attachProof(
  msg: DidCommV2PlaintextMessage,
  key: Ed25519Key,
  statementType: string = STATEMENT_TYPE,
  id: string = PROOF_ID
): DidCommV2PlaintextMessage {
  if (!msg.from || !msg.to) throw new Error('set from and to before adding a proof')
  const isProof = (a: { id?: string }) => a.id === PROOF_ID || a.id === PRIOR_PROOF_ID
  const unsigned = { ...msg, attachments: (msg.attachments ?? []).filter((a) => !isProof(a)) }
  const proofs = (msg.attachments ?? []).filter((a) => isProof(a) && a.id !== id)
  const claim = statement(unsigned, statementType)
  const header = b64url(jcs({ alg: 'EdDSA', kid: key.kid }))
  const signature = b64url(key.sign(new TextEncoder().encode(`${header}.${b64url(jcs(claim))}`)))
  return {
    ...unsigned,
    attachments: [
      ...unsigned.attachments,
      ...proofs,
      {
        id,
        media_type: 'application/json',
        description: 'did:key signature over this message',
        data: { json: claim, jws: `${header}..${signature}` },
      },
    ],
  }
}
