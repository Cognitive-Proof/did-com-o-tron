// The wallet side of CAWG Sign-off 1.0, `direct` mode: check a `request`,
// ask the user, answer with a `consent` (X.509 chain, the consent credential
// cosigned, a did:key proof), check and sign the `sign-request`, and wait
// for the `ack`. Mirrors did-com-o-tron's Rust test wallet.
import { X509Certificate, randomUUID } from 'node:crypto'

import type { AgentContext } from '@credo-ts/core'
import {
  type DidCommConnectionRecord,
  type DidCommInboundMessageContext,
  type DidCommV2PlaintextMessage,
  getOutboundDidCommMessageContext,
} from '@credo-ts/didcomm'

import { b64, b64url, type Ed25519Key, fromB64, fromB64url, sha256 } from './codec.js'
import {
  CawgAckMessage,
  CawgOutboundMessage,
  type CawgRequestMessage,
  type CawgSignRequestMessage,
  PROBLEM_REPORT,
  problem,
  TYPES,
} from './messages.js'
import { attachProof } from './proof.js'
import { checkSigStructure, decodeSigStructure } from './sigStructure.js'
import { addProof, didOfVm, privateTermsDigest, verifyProofs } from './vc.js'

export interface RequestView {
  id: string
  purpose: string
  requester: string
  asset?: CawgRequestMessage['asset']
  assertions: { label: string; summary: string }[]
  role: string[]
  thumbnail?: { mediaType: string; bytes: Uint8Array }
  consent?: Record<string, unknown>
  agreement?: { salt: string; agreement: unknown }
}

export type Outcome =
  | { status: 'signed'; manifestLabel?: string; assetSha256?: string }
  | { status: 'declined' }
  | { status: 'refused'; code: string; comment: string }
  | { status: 'problem'; code: string; comment: string }

export interface CawgSignoffConfig {
  /** The certificate's Ed25519 key: its did:key signs proofs and consent. */
  key: Ed25519Key
  /** X.509 chain, DER, leaf first. */
  chain: Uint8Array[]
  /** The CAWG root this wallet's chain leads to (checked against `accepted_roots`). */
  root?: Uint8Array
  /** Asked before consenting; true to go ahead. */
  approve?: (request: RequestView) => boolean | Promise<boolean>
  /** Progress lines. */
  observer?: (line: string) => void
}

class Refusal extends Error {
  constructor(
    readonly code: string,
    message: string
  ) {
    super(message)
  }
}

interface Exchange {
  request: CawgRequestMessage
  view: RequestView
  consented: boolean
}

const now = () => Math.floor(Date.now() / 1000)

export class CawgSignoffService {
  readonly emails: string[]
  private readonly exchanges = new Map<string, Exchange>()
  private readonly waiters = new Map<string, (outcome: Outcome) => void>()
  private readonly outcomes: Outcome[] = []
  private nextOutcome?: (outcome: Outcome) => void
  /** Out-of-band invitation ids this wallet accepted, per connection. */
  private readonly invitations = new Map<string, string>()

  constructor(readonly config: CawgSignoffConfig) {
    const leaf = new X509Certificate(Buffer.from(config.chain[0]))
    this.emails = (leaf.subjectAltName ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.startsWith('email:'))
      .map((s) => s.slice('email:'.length))
    const leafKey = leaf.publicKey.export({ format: 'jwk' }).x
    if (leafKey !== b64url(config.key.publicKey)) throw new Error("the key is not the leaf certificate's key")
  }

  private log(line: string) {
    this.config.observer?.(line)
  }

  /** Ties requests on `connectionId` to the invitation it came from (`pthid`). */
  expectInvitation(connectionId: string, invitationId: string) {
    this.invitations.set(connectionId, invitationId)
  }

  /** The next exchange's outcome. */
  nextResult(): Promise<Outcome> {
    const ready = this.outcomes.shift()
    if (ready) return Promise.resolve(ready)
    return new Promise((resolve) => {
      this.nextOutcome = resolve
    })
  }

  /** Outcomes that settle once Credo has sent our last message (decline, problem report). */
  private readonly afterSend = new Map<string, Outcome>()

  /** Called for every message Credo sends. */
  sent(messageId: string) {
    const outcome = this.afterSend.get(messageId)
    if (!outcome) return
    this.afterSend.delete(messageId)
    this.finish(outcome)
  }

  private finishAfter(message: DidCommV2PlaintextMessage, outcome: Outcome) {
    this.afterSend.set(message.id, outcome)
    return message
  }

  private finish(outcome: Outcome) {
    if (this.nextOutcome) {
      const resolve = this.nextOutcome
      this.nextOutcome = undefined
      resolve(outcome)
    } else this.outcomes.push(outcome)
  }

  // ------------------------------------------------------------ messages

  async processRequest(ctx: DidCommInboundMessageContext<CawgRequestMessage>) {
    const connection = ctx.assertReadyConnection()
    const msg = ctx.message
    const view: RequestView = {
      id: msg.id,
      purpose: msg.purpose,
      requester: msg.requester_did,
      asset: msg.asset,
      assertions: msg.assertions ?? [],
      role: msg.role ?? [],
      consent: msg.json<Record<string, unknown>>('consent'),
      agreement: msg.json<{ salt: string; agreement: unknown }>('agreement'),
    }
    const thumb = msg.attachment('thumb')
    if (thumb?.data.base64) view.thumbnail = { mediaType: thumb.mimeType ?? '', bytes: fromB64(thumb.data.base64) }
    this.log(`request: ${msg.mode} from ${msg.requester_did}: ${msg.purpose}`)

    try {
      this.checkRequest(msg, view, connection)
    } catch (e) {
      const r = e instanceof Refusal ? e : new Refusal(problem.payloadMismatch, String(e))
      this.log(`refused: ${r.code}: ${r.message}`)
      const report = this.problemReport(msg.id, r.code, r.message)
      return this.reply(ctx.agentContext, connection, this.finishAfter(report, { status: 'refused', code: r.code, comment: r.message }))
    }

    const approved = (await this.config.approve?.(view)) ?? true
    if (!approved) {
      this.log('declined')
      const decline = this.plaintext(TYPES.decline, { reason: 'declined by the wallet user' }, msg.id)
      return this.reply(ctx.agentContext, connection, this.finishAfter(decline, { status: 'declined' }))
    }

    const attachments: DidCommV2PlaintextMessage['attachments'] = [
      { id: 'x5c', media_type: 'application/pkix-cert', data: { json: this.config.chain.map(b64) } },
    ]
    if (view.consent) {
      const cosigned = addProof(view.consent, this.config.key)
      attachments.push({ id: 'consent', media_type: 'application/vc', data: { json: cosigned } })
      this.log('consent credential cosigned')
    }
    const consent = this.plaintext(TYPES.consent, { challenge: msg.challenge, signer_key: this.config.key.didKey }, msg.id, attachments)
    this.exchanges.set(msg.id, { request: msg, view, consented: true })
    this.log(`consent sent, proof by ${this.config.key.didKey}`)
    return this.reply(ctx.agentContext, connection, consent, true)
  }

  async processSignRequest(ctx: DidCommInboundMessageContext<CawgSignRequestMessage>) {
    const connection = ctx.assertReadyConnection()
    const msg = ctx.message
    const exchange = msg.threadId ? this.exchanges.get(msg.threadId) : undefined
    const refuse = (code: string, comment: string) => {
      this.log(`refused to sign: ${comment}`)
      const report = this.problemReport(msg.threadId ?? msg.id, code, comment)
      return this.reply(ctx.agentContext, connection, this.finishAfter(report, { status: 'refused', code, comment }))
    }
    if (!exchange?.consented) return refuse(problem.payloadMismatch, 'no consent was given in this thread')
    if (msg.timing?.expiresTime && msg.timing.expiresTime.getTime() < Date.now()) return refuse(problem.expired, 'the sign-request has expired')
    if (msg.alg !== 'Ed25519') return refuse(problem.payloadMismatch, `unsupported alg ${msg.alg}`)
    const toBeSigned = fromB64url(msg.to_be_signed)
    try {
      const info = decodeSigStructure(toBeSigned)
      checkSigStructure(info, exchange.view.assertions.map((a) => a.label), this.config.chain[0])
      this.log(`sign-request checked: ${info.sigType} over ${info.referenced.join(', ')}`)
    } catch (e) {
      return refuse(problem.payloadMismatch, e instanceof Error ? e.message : String(e))
    }
    const signature = this.config.key.sign(toBeSigned)
    this.log('signature sent')
    return this.reply(ctx.agentContext, connection, this.plaintext(TYPES.signature, { signature: b64url(signature) }, exchange.request.id))
  }

  async processAck(ctx: DidCommInboundMessageContext<CawgAckMessage>) {
    const msg = ctx.message
    this.log(`ack: ${msg.status}${msg.manifest_label ? ` (${msg.manifest_label})` : ''}`)
    if (msg.threadId) this.exchanges.delete(msg.threadId)
    if (msg.status === 'signed') this.finish({ status: 'signed', manifestLabel: msg.manifest_label, assetSha256: msg.asset_sha256 })
  }

  /** A problem report from did-com-o-tron about one of our exchanges. */
  processProblemReport(plaintext: { code?: string; comment?: string; threadId?: string }) {
    if (plaintext.threadId && !this.exchanges.has(plaintext.threadId)) return
    const outcome: Outcome = { status: 'problem', code: plaintext.code ?? '', comment: plaintext.comment ?? '' }
    this.log(`problem from did-com-o-tron: ${outcome.code}: ${outcome.comment}`)
    this.finish(outcome)
  }

  // ------------------------------------------------------------ checks

  private checkRequest(msg: CawgRequestMessage, view: RequestView, connection: DidCommConnectionRecord) {
    if (msg.mode !== 'direct') throw new Refusal(problem.unsupportedMode, `mode \`${msg.mode}\` is not supported by this wallet`)
    if (!msg.asset) throw new Refusal(problem.payloadMismatch, 'a direct request needs an asset')
    if (msg.timing?.expiresTime && msg.timing.expiresTime.getTime() < Date.now()) throw new Refusal(problem.expired, 'the request has expired')
    const invitation = this.invitations.get(connection.id)
    if (invitation && msg.thread?.parentThreadId !== invitation) {
      throw new Refusal(problem.payloadMismatch, 'the request is not tied to the invitation this wallet accepted')
    }
    if (!msg.x509?.alg?.includes('Ed25519')) throw new Refusal(problem.untrustedCert, 'the requester does not accept Ed25519')
    if (this.config.root && !msg.x509.accepted_roots.includes(b64url(sha256(this.config.root)))) {
      throw new Refusal(problem.untrustedCert, "the requester does not accept this wallet's CAWG root")
    }
    if (!msg.challenge) throw new Refusal(problem.invalidChallenge, 'no challenge')
    if (Boolean(msg.consent) !== Boolean(view.consent)) {
      throw new Refusal(problem.consentTampered, '`consent` and the consent attachment must come together')
    }
    if (view.consent) this.checkConsent(view)
  }

  private checkConsent(view: RequestView) {
    const credential = view.consent as Record<string, unknown>
    const issuer = String(credential.issuer ?? '')
    const proofs = verifyProofs(credential)
    if (!proofs.length || !proofs.every((p) => p.valid) || !proofs.some((p) => didOfVm(p.verificationMethod) === issuer)) {
      throw new Refusal(problem.consentTampered, 'the consent credential has no valid issuer proof')
    }
    const subject = String((credential.credentialSubject as Record<string, unknown>)?.id ?? '')
    const email = subject.startsWith('mailto:') ? subject.slice('mailto:'.length).toLowerCase() : undefined
    if (!email || !this.emails.some((e) => e.toLowerCase() === email)) {
      throw new Refusal(problem.emailMismatch, `the consent names ${subject}, not this wallet's certificate (${this.emails.join(', ')})`)
    }
    if (!view.assertions.some((a) => a.label === 'cawg.consent')) {
      throw new Refusal(problem.consentTampered, 'consent is attached but `cawg.consent` is not announced')
    }
    if (view.agreement) {
      const digest = privateTermsDigest(view.agreement.salt, view.agreement.agreement)
      const claimed = ((credential.credentialSubject as Record<string, unknown>)?.privateTermsDigest as Record<string, unknown>)?.digest
      if (claimed !== digest) throw new Refusal(problem.consentTampered, "the private agreement does not match the credential's privateTermsDigest")
    }
  }

  // ------------------------------------------------------------ sending

  private plaintext(type: string, body: Record<string, unknown>, thid: string, attachments?: DidCommV2PlaintextMessage['attachments']) {
    const msg: DidCommV2PlaintextMessage = { id: randomUUID(), type, thid, created_time: now(), body }
    if (attachments?.length) msg.attachments = attachments
    return msg
  }

  private problemReport(thid: string, code: string, comment: string): DidCommV2PlaintextMessage {
    return { id: randomUUID(), type: PROBLEM_REPORT, pthid: thid, body: { code, comment } }
  }

  /** Addresses `msg` on `connection` (adding a proof if asked) and hands it to Credo. */
  private reply(agentContext: AgentContext, connection: DidCommConnectionRecord, msg: DidCommV2PlaintextMessage, withProof = false) {
    if (!connection.did || !connection.theirDid) throw new Error('connection has no DIDs')
    let addressed: DidCommV2PlaintextMessage = { ...msg, from: connection.did, to: [connection.theirDid] }
    if (withProof) addressed = attachProof(addressed, this.config.key)
    return getOutboundDidCommMessageContext(agentContext, { connectionRecord: connection, message: new CawgOutboundMessage(addressed) })
  }
}
