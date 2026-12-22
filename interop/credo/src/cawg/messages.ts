// CAWG Sign-off 1.0 messages for Credo (DIDComm v2 only).
//
// Inbound messages are plain classes: Credo keeps every body field of the
// v2 plaintext on the instance (normalized to v1 shape: body at the top
// level, attachments in `appendedAttachments`). Outbound messages carry the
// whole v2 plaintext, so its `from`, `to` and attachments are exactly what
// the `proof` attachment signs.
import { type DidCommAttachment, DidCommMessage, type DidCommV2PlaintextMessage, parseMessageType } from '@credo-ts/didcomm'

export const PIURI = 'https://cawg.io/protocols/cawg-signoff/1.0'
export const TYPES = {
  request: `${PIURI}/request`,
  consent: `${PIURI}/consent`,
  signRequest: `${PIURI}/sign-request`,
  signature: `${PIURI}/signature`,
  ack: `${PIURI}/ack`,
  decline: `${PIURI}/decline`,
  grant: `${PIURI}/grant`,
  notice: `${PIURI}/notice`,
  revoke: `${PIURI}/revoke`,
} as const
export const PROBLEM_REPORT = 'https://didcomm.org/report-problem/2.0/problem-report'

export const problem = {
  expired: 'e.p.msg.cawg-signoff.expired',
  invalidChallenge: 'e.p.msg.cawg-signoff.invalid-challenge',
  untrustedCert: 'e.p.msg.cawg-signoff.untrusted-cert',
  emailMismatch: 'e.p.msg.cawg-signoff.email-mismatch',
  consentTampered: 'e.p.msg.cawg-signoff.consent-tampered',
  payloadMismatch: 'e.p.msg.cawg-signoff.payload-mismatch',
  unsupportedMode: 'e.p.msg.cawg-signoff.unsupported-mode',
  delegationInvalid: 'e.p.msg.cawg-signoff.delegation-invalid',
  outOfScope: 'e.p.msg.cawg-signoff.out-of-scope',
  assertionMismatch: 'e.p.msg.cawg-signoff.assertion-mismatch',
} as const

abstract class CawgInboundMessage extends DidCommMessage {
  constructor() {
    super()
    Object.assign(this, { supportedDidCommVersions: ['v2'] })
  }

  attachment(id: string): DidCommAttachment | undefined {
    return this.appendedAttachments?.find((a) => a.id === id)
  }

  json<T = unknown>(id: string): T | undefined {
    return this.attachment(id)?.data.json as T | undefined
  }
}

export interface AssetInfo {
  format: string
  sha256: string
  thumbnail?: string
  active_manifest?: string
  title?: string
}

/** What a delegation allows: one domain and production, a set of uses. */
export interface Scope {
  domain: string
  production: string
  uses: string[]
}

/** `delegate`: what to grant. `delegated`: what the agent must hold. */
export interface DelegationRequest {
  agent: string
  principal?: string
  scope: Scope
  valid_from: string
  valid_until: string
  status: { statusListCredential: string; statusListIndex: string }
}

export class CawgRequestMessage extends CawgInboundMessage {
  static readonly type = parseMessageType(TYPES.request)
  declare mode: string
  declare purpose: string
  declare requester_did: string
  declare challenge: string
  declare asset?: AssetInfo
  declare assertions: { label: string; summary: string }[]
  declare role: string[]
  declare x509: { accepted_roots: string[]; alg: string[] }
  declare consent?: string
  declare delegation?: DelegationRequest
  constructor() {
    super()
    ;(this as { type: string }).type = CawgRequestMessage.type.messageTypeUri
  }
}

export class CawgSignRequestMessage extends CawgInboundMessage {
  static readonly type = parseMessageType(TYPES.signRequest)
  declare alg: string
  declare to_be_signed: string
  constructor() {
    super()
    ;(this as { type: string }).type = CawgSignRequestMessage.type.messageTypeUri
  }
}

export class CawgAckMessage extends CawgInboundMessage {
  static readonly type = parseMessageType(TYPES.ack)
  declare status: string
  declare grant_id?: string
  declare manifest_label?: string
  declare asset_sha256?: string
  declare identity_label?: string
  constructor() {
    super()
    ;(this as { type: string }).type = CawgAckMessage.type.messageTypeUri
  }
}

/** An asset was signed under a grant this wallet issued. */
export class CawgNoticeMessage extends CawgInboundMessage {
  static readonly type = parseMessageType(TYPES.notice)
  declare grant_id: string
  declare asset_sha256: string
  declare manifest_label: string
  declare signed_at: string
  declare agent: string
  constructor() {
    super()
    ;(this as { type: string }).type = CawgNoticeMessage.type.messageTypeUri
  }
}

/** did-com-o-tron revoked a grant this wallet issued. */
export class CawgRevokeMessage extends CawgInboundMessage {
  static readonly type = parseMessageType(TYPES.revoke)
  declare grant_id: string
  declare reason?: string
  constructor() {
    super()
    ;(this as { type: string }).type = CawgRevokeMessage.type.messageTypeUri
  }
}

/** An outbound message given as its complete v2 plaintext. */
export class CawgOutboundMessage extends DidCommMessage {
  constructor(private readonly plaintext?: DidCommV2PlaintextMessage) {
    super()
    Object.assign(this, { supportedDidCommVersions: ['v2'] })
    if (plaintext) {
      this.id = plaintext.id
      ;(this as { type: string }).type = plaintext.type
    }
  }

  toV2Plaintext(): DidCommV2PlaintextMessage {
    if (!this.plaintext) throw new Error('outbound message without a plaintext')
    return structuredClone(this.plaintext)
  }
}
