// The wallet side of CAWG Sign-off 1.0. Mirrors did-com-o-tron's Rust test
// wallet.
//
// - `direct`: check a `request`, ask the user, answer with a `consent` (X.509
//   chain, the consent credential cosigned, a did:key proof), check and sign
//   the `sign-request`, and wait for the `ack`.
// - `delegate` (as the principal): check the scope and window, issue a
//   delegation credential and answer with a `grant`; then hear `notice`s of
//   what was signed under it, and revoke it (or hear that it was revoked).
// - `delegated` (as a remote agent): check the relayed delegation names this
//   agent, comes from the principal, is in its window and covers the use
//   asked for; countersign it (once), cosign any consent for the principal
//   that stays within it, and sign.
import { X509Certificate, randomUUID } from 'node:crypto'

import type { AgentContext } from '@credo-ts/core'
import {
  DidCommConnectionService,
  type DidCommConnectionRecord,
  type DidCommInboundMessageContext,
  DidCommMessageSender,
  type DidCommV2PlaintextMessage,
  getOutboundDidCommMessageContext,
} from '@credo-ts/didcomm'

import { b64, b64url, didKeyPublic, type Ed25519Key, fromB64, fromB64url, sha256 } from './codec.js'
import {
  type CawgAckMessage,
  type CawgNoticeMessage,
  CawgOutboundMessage,
  type CawgRequestMessage,
  type CawgRevokeMessage,
  type CawgSignRequestMessage,
  type DelegationRequest,
  PROBLEM_REPORT,
  problem,
  type Scope,
  TYPES,
} from './messages.js'
import { attachProof } from './proof.js'
import { checkSigStructure, confirmIdentityAssertion, decodeSigStructure, type SignerPayloadInfo } from './sigStructure.js'
import { addProof, didOfVm, privateTermsDigest, verifyProofs } from './vc.js'

type Json = Record<string, unknown>

export interface RequestView {
  id: string
  mode: string
  purpose: string
  requester: string
  asset?: CawgRequestMessage['asset']
  assertions: { label: string; summary: string }[]
  role: string[]
  thumbnail?: { mediaType: string; bytes: Uint8Array }
  consent?: Json
  agreement?: { salt: string; agreement: unknown }
  /** `delegate`: what to grant; `delegated`: the use asked for. */
  delegationRequest?: DelegationRequest
  /** `delegated`: the delegation credential the agent signs under. */
  delegation?: Json
}

export type Outcome =
  | { status: 'signed'; manifestLabel?: string; assetSha256?: string; grantId?: string; identityLabel?: string }
  | { status: 'granted'; grantId: string; credential: Json }
  | { status: 'declined' }
  | { status: 'refused'; code: string; comment: string }
  | { status: 'problem'; code: string; comment: string }

/** Something did-com-o-tron sent about a grant after it was made. */
export type GrantEvent =
  | { kind: 'notice'; grantId: string; manifestLabel: string; assetSha256: string; signedAt: string; agent: string }
  | { kind: 'revoked'; grantId: string; reason?: string }

export interface CawgSignoffConfig {
  /** The certificate's Ed25519 key: its did:key signs proofs, consent and delegations. */
  key: Ed25519Key
  /** X.509 chain, DER, leaf first. */
  chain: Uint8Array[]
  /** The CAWG root this wallet's chain leads to (checked against `accepted_roots`). */
  root?: Uint8Array
  /** Asked before consenting or granting; true to go ahead. */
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
  view: RequestView
  /** consent (direct, delegated) or grant (delegate) sent. */
  answered: boolean
  /** What this wallet signed, to confirm the identity assertion returned in `ack`. */
  signed?: { info: SignerPayloadInfo; signature: Uint8Array }
}

/** A queue of values for whoever asks next. */
class Queue<T> {
  private readonly ready: T[] = []
  private readonly waiting: ((value: T) => void)[] = []
  push(value: T) {
    const next = this.waiting.shift()
    if (next) next(value)
    else this.ready.push(value)
  }
  next(): Promise<T> {
    const value = this.ready.shift()
    if (value !== undefined) return Promise.resolve(value)
    return new Promise((resolve) => this.waiting.push(resolve))
  }
}

const unixNow = () => Math.floor(Date.now() / 1000)
const MAX_DELEGATION_DAYS = 31
const DELEGATION_TYPE = 'CawgDelegationCredential'
const DELEGATION_CONTEXT = 'https://cawg.io/delegation/v1'
const DELEGATION_LABEL = 'cawg.delegation'
const DELEGATION_EVIDENCE = 'DelegationEvidence'

const subjectOf = (vc: Json) => (vc.credentialSubject ?? {}) as Json
const permits = (held: Scope, asked: Scope) =>
  held.domain === asked.domain && held.production === asked.production && asked.uses.every((u) => held.uses.includes(u))

/** The uses a consent credential allows: `permittedUses`, plus `aiTraining`
 *  and `digitalReplica` when it allows those. */
function consentUses(credential: Json): string[] {
  const terms = (subjectOf(credential).consent ?? {}) as Json
  const uses = Array.isArray(terms.permittedUses) ? terms.permittedUses.filter((u): u is string => typeof u === 'string') : []
  for (const extra of ['aiTraining', 'digitalReplica']) if (terms[extra] === 'allowed') uses.push(extra)
  return uses
}

export class CawgSignoffService {
  readonly emails: string[]
  private readonly exchanges = new Map<string, Exchange>()
  private readonly outcomes = new Queue<Outcome>()
  private readonly events = new Queue<GrantEvent>()
  /** Out-of-band invitation ids this wallet accepted, per connection. */
  private readonly invitations = new Map<string, string>()
  /** Grants this wallet issued: grant id → connection id. */
  private readonly grants = new Map<string, string>()
  /** Revokes waiting for did-com-o-tron's answer, by message id. */
  private readonly revokes = new Map<string, { resolve: () => void; reject: (e: Error) => void }>()
  /** Outcomes that settle once Credo has sent our last message (decline, problem report). */
  private readonly afterSend = new Map<string, Outcome>()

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

  get didKey() {
    return this.config.key.didKey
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
    return this.outcomes.next()
  }

  /** The next `notice` or `revoke` about a grant this wallet issued. */
  nextEvent(): Promise<GrantEvent> {
    return this.events.next()
  }

  /** Called for every message Credo sends. */
  sent(messageId: string) {
    const outcome = this.afterSend.get(messageId)
    if (!outcome) return
    this.afterSend.delete(messageId)
    this.outcomes.push(outcome)
  }

  private finishAfter(message: DidCommV2PlaintextMessage, outcome: Outcome) {
    this.afterSend.set(message.id, outcome)
    return message
  }

  // ------------------------------------------------------------ messages

  async processRequest(ctx: DidCommInboundMessageContext<CawgRequestMessage>) {
    const connection = ctx.assertReadyConnection()
    const msg = ctx.message
    const view: RequestView = {
      id: msg.id,
      mode: msg.mode,
      purpose: msg.purpose,
      requester: msg.requester_did,
      asset: msg.asset,
      assertions: msg.assertions ?? [],
      role: msg.role ?? [],
      consent: msg.json<Json>('consent'),
      agreement: msg.json<{ salt: string; agreement: unknown }>('agreement'),
      delegationRequest: msg.delegation,
      delegation: msg.json<Json>('delegation'),
    }
    const thumb = msg.attachment('thumb')
    if (thumb?.data.base64) view.thumbnail = { mediaType: thumb.mimeType ?? '', bytes: fromB64(thumb.data.base64) }
    this.log(`request: ${msg.mode} from ${msg.requester_did}: ${msg.purpose}`)

    const refuse = (r: Refusal) => {
      this.log(`refused: ${r.code}: ${r.message}`)
      const report = this.problemReport(msg.id, r.code, r.message)
      return this.reply(ctx.agentContext, connection, this.finishAfter(report, { status: 'refused', code: r.code, comment: r.message }))
    }
    try {
      this.checkRequest(msg, view, connection)
    } catch (e) {
      return refuse(e instanceof Refusal ? e : new Refusal(problem.payloadMismatch, String(e)))
    }

    const approved = (await this.config.approve?.(view)) ?? true
    if (!approved) {
      this.log('declined')
      const decline = this.plaintext(TYPES.decline, { reason: 'declined by the wallet user' }, msg.id)
      return this.reply(ctx.agentContext, connection, this.finishAfter(decline, { status: 'declined' }))
    }

    const attachments: NonNullable<DidCommV2PlaintextMessage['attachments']> = [
      { id: 'x5c', media_type: 'application/pkix-cert', data: { json: this.config.chain.map(b64) } },
    ]
    const body = { challenge: msg.challenge, signer_key: this.didKey }

    if (msg.mode === 'delegate') {
      let credential: Json
      try {
        credential = this.issueDelegation(msg)
      } catch (e) {
        return refuse(new Refusal(problem.delegationInvalid, e instanceof Error ? e.message : String(e)))
      }
      attachments.push({ id: 'delegation', media_type: 'application/vc', data: { json: credential } })
      this.exchanges.set(msg.id, { view, answered: true })
      this.log(`grant sent: ${credential.id}, proof by ${this.didKey}`)
      return this.reply(ctx.agentContext, connection, this.plaintext(TYPES.grant, body, msg.id, attachments), true)
    }

    if (view.delegation) {
      const signers = verifyProofs(view.delegation).map((p) => didOfVm(p.verificationMethod))
      const delegation = signers.includes(this.didKey) ? view.delegation : addProof(view.delegation, this.config.key)
      if (delegation !== view.delegation) this.log('delegation countersigned')
      attachments.push({ id: 'delegation', media_type: 'application/vc', data: { json: delegation } })
    }
    if (view.consent) {
      attachments.push({ id: 'consent', media_type: 'application/vc', data: { json: addProof(view.consent, this.config.key) } })
      this.log('consent credential cosigned')
    }
    this.exchanges.set(msg.id, { view, answered: true })
    this.log(`consent sent, proof by ${this.didKey}`)
    return this.reply(ctx.agentContext, connection, this.plaintext(TYPES.consent, body, msg.id, attachments), true)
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
    if (!exchange?.answered || exchange.view.mode === 'delegate') return refuse(problem.payloadMismatch, 'no consent was given in this thread')
    if (msg.timing?.expiresTime && msg.timing.expiresTime.getTime() < Date.now()) return refuse(problem.expired, 'the sign-request has expired')
    if (msg.alg !== 'Ed25519') return refuse(problem.payloadMismatch, `unsupported alg ${msg.alg}`)
    const toBeSigned = fromB64url(msg.to_be_signed)
    let info: SignerPayloadInfo
    try {
      info = decodeSigStructure(toBeSigned)
      checkSigStructure(info, exchange.view.assertions.map((a) => a.label), exchange.view.role, this.config.chain[0])
      this.log(`sign-request checked: ${info.sigType} over ${info.referenced.join(', ')}`)
    } catch (e) {
      return refuse(problem.payloadMismatch, e instanceof Error ? e.message : String(e))
    }
    const signature = this.config.key.sign(toBeSigned)
    exchange.signed = { info, signature }
    this.log('signature sent')
    return this.reply(ctx.agentContext, connection, this.plaintext(TYPES.signature, { signature: b64url(signature) }, exchange.view.id))
  }

  async processAck(ctx: DidCommInboundMessageContext<CawgAckMessage>) {
    const msg = ctx.message
    const thid = msg.threadId
    this.log(`ack: ${msg.status}${msg.grant_id ? ` (grant ${msg.grant_id})` : ''}${msg.manifest_label ? ` (${msg.manifest_label})` : ''}`)

    const revoke = this.revokes.get(thid)
    if (revoke) {
      this.revokes.delete(thid)
      return revoke.resolve()
    }
    const exchange = this.exchanges.get(thid)
    this.exchanges.delete(thid)
    if (exchange?.view.mode === 'delegate') {
      const credential = msg.json<Json>('delegation')
      if (!msg.grant_id || !credential) {
        return this.outcomes.push({ status: 'problem', code: problem.delegationInvalid, comment: 'ack without grant_id or the delegation' })
      }
      // Two proofs when the requester is the agent (flow 2); just ours when
      // a remote agent will countersign (flow 3).
      const proofs = verifyProofs(credential)
      const firstMine = proofs.length > 0 && didOfVm(proofs[0].verificationMethod) === this.didKey
      if (!firstMine || proofs.length > 2 || !proofs.every((p) => p.valid)) {
        return this.outcomes.push({
          status: 'problem',
          code: problem.delegationInvalid,
          comment: 'the delegation returned in ack does not carry our proof (and at most the agent’s)',
        })
      }
      this.grants.set(msg.grant_id, ctx.assertReadyConnection().id)
      return this.outcomes.push({ status: 'granted', grantId: msg.grant_id, credential })
    }
    if (msg.status !== 'signed') return
    // The identity assertion as it went into the manifest.
    try {
      if (!exchange?.signed) throw new Error('ack without a signature from this wallet')
      const attached = msg.attachment('identity')?.data.base64
      if (!attached) throw new Error('ack without the identity assertion')
      confirmIdentityAssertion(fromB64(attached), exchange.signed.info, exchange.signed.signature)
    } catch (e) {
      const comment = e instanceof Error ? e.message : String(e)
      this.log(`identity assertion not confirmed: ${comment}`)
      const report = this.problemReport(thid, problem.assertionMismatch, comment)
      return this.reply(ctx.agentContext, ctx.assertReadyConnection(), this.finishAfter(report, { status: 'problem', code: problem.assertionMismatch, comment }))
    }
    this.log(`identity assertion confirmed: ${msg.identity_label ?? 'cawg.identity'}`)
    this.outcomes.push({ status: 'signed', manifestLabel: msg.manifest_label, assetSha256: msg.asset_sha256, grantId: msg.grant_id, identityLabel: msg.identity_label })
  }

  async processNotice(ctx: DidCommInboundMessageContext<CawgNoticeMessage>) {
    const msg = ctx.message
    this.log(`notice: ${msg.manifest_label} signed under ${msg.grant_id} by ${msg.agent}`)
    this.events.push({ kind: 'notice', grantId: msg.grant_id, manifestLabel: msg.manifest_label, assetSha256: msg.asset_sha256, signedAt: msg.signed_at, agent: msg.agent })
  }

  async processRevoke(ctx: DidCommInboundMessageContext<CawgRevokeMessage>) {
    const msg = ctx.message
    this.log(`revoked by did-com-o-tron: ${msg.grant_id}${msg.reason ? ` (${msg.reason})` : ''}`)
    this.grants.delete(msg.grant_id)
    this.events.push({ kind: 'revoked', grantId: msg.grant_id, reason: msg.reason })
  }

  /** A problem report from did-com-o-tron about one of our exchanges or revokes. */
  processProblemReport(plaintext: { code?: string; comment?: string; threadId?: string }) {
    const code = plaintext.code ?? ''
    const comment = plaintext.comment ?? ''
    const revoke = plaintext.threadId ? this.revokes.get(plaintext.threadId) : undefined
    if (revoke && plaintext.threadId) {
      this.revokes.delete(plaintext.threadId)
      return revoke.reject(new Error(`revoke refused: ${code}: ${comment}`))
    }
    if (plaintext.threadId && !this.exchanges.has(plaintext.threadId)) return
    this.log(`problem from did-com-o-tron: ${code}: ${comment}`)
    this.outcomes.push({ status: 'problem', code, comment })
  }

  /** Revokes a grant this wallet issued: a `revoke` with a proof by the
   *  principal's key, on the connection the grant was made on. Resolves on
   *  did-com-o-tron's ack. */
  async revoke(agentContext: AgentContext, grantId: string, reason?: string): Promise<void> {
    const connectionId = this.grants.get(grantId)
    if (!connectionId) throw new Error(`no grant ${grantId} from this wallet`)
    const connection = await agentContext.dependencyManager.resolve(DidCommConnectionService).getById(agentContext, connectionId)
    const body: Json = { grant_id: grantId }
    if (reason) body.reason = reason
    const msg: DidCommV2PlaintextMessage = { id: randomUUID(), type: TYPES.revoke, created_time: unixNow(), body }
    const answered = new Promise<void>((resolve, reject) => this.revokes.set(msg.id, { resolve, reject }))
    const outbound = await this.reply(agentContext, connection, msg, true)
    await agentContext.dependencyManager.resolve(DidCommMessageSender).sendMessage(outbound)
    this.log(`revoke sent for ${grantId}, proof by ${this.didKey}`)
    await answered
    this.grants.delete(grantId)
  }

  // ------------------------------------------------------------ checks

  private checkRequest(msg: CawgRequestMessage, view: RequestView, connection: DidCommConnectionRecord) {
    switch (msg.mode) {
      case 'direct':
        if (!msg.asset) throw new Refusal(problem.payloadMismatch, 'a direct request needs an asset')
        break
      case 'delegate':
        this.checkDelegate(msg)
        break
      case 'delegated':
        if (!msg.asset) throw new Refusal(problem.payloadMismatch, 'a delegated request needs an asset')
        this.checkDelegated(msg, view.delegation)
        break
      default:
        throw new Refusal(problem.unsupportedMode, `mode \`${msg.mode}\` is not supported`)
    }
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

  /** Before granting: a sane scope, a window of at most 31 days that hasn't
   *  ended, an agent did:key, and a status entry. */
  private checkDelegate(msg: CawgRequestMessage) {
    const invalid = (e: string) => new Refusal(problem.delegationInvalid, e)
    const d = msg.delegation
    if (!d) throw invalid('a delegate request needs `delegation`')
    if (msg.asset || msg.consent) throw invalid('a delegate request carries no asset or consent')
    const { domain, production, uses } = d.scope ?? ({} as Scope)
    if (!['identity', 'asset'].includes(domain)) throw invalid('domain must be `identity` or `asset`')
    if (typeof production !== 'string' || production.trim() !== production || !production.includes(':') || production.length > 512) {
      throw invalid('production must be a URI, e.g. urn:example:production:summer-shoot')
    }
    if (!Array.isArray(uses) || uses.length === 0 || uses.length > 50) throw invalid('between 1 and 50 uses')
    const seen = new Set<string>()
    for (const u of uses) {
      if (typeof u !== 'string' || !u || u.trim() !== u || u.length > 128 || seen.has(u)) throw invalid(`invalid or duplicate use \`${u}\``)
      seen.add(u)
    }
    const from = Date.parse(d.valid_from)
    const until = Date.parse(d.valid_until)
    if (Number.isNaN(from) || Number.isNaN(until)) throw invalid('bad validity window')
    if (until <= from || until - from > MAX_DELEGATION_DAYS * 86_400_000) throw invalid(`the window must be at most ${MAX_DELEGATION_DAYS} days`)
    if (until < Date.now()) throw invalid('the window has already ended')
    try {
      didKeyPublic(d.agent)
    } catch {
      throw invalid('the agent must be an Ed25519 did:key')
    }
    const status = d.status ?? ({} as DelegationRequest['status'])
    if (!/^https?:\/\//.test(status.statusListCredential ?? '') || !/^\d+$/.test(status.statusListIndex ?? '')) {
      throw invalid('the status entry needs a list URL and a numeric index')
    }
  }

  /** As a remote agent: the relayed credential is to this agent, from the
   *  principal named, signed by them (and at most by this agent), in its
   *  window, with no onward delegation, and covers the use asked for. (The
   *  requester hosts the status list and checks it live.) */
  private checkDelegated(msg: CawgRequestMessage, vc: Json | undefined) {
    const invalid = (e: string) => new Refusal(problem.delegationInvalid, e)
    const d = msg.delegation
    if (!d) throw invalid('a delegated request needs `delegation`')
    if (!vc) throw invalid('no delegation credential attached')
    const subject = subjectOf(vc)
    if (subject.id !== this.didKey || d.agent !== this.didKey) throw invalid('the delegation is not to this agent')
    if (d.principal !== subject.principal) throw invalid('the delegation is from another principal')
    const types = Array.isArray(vc.type) ? vc.type : []
    if (!types.includes(DELEGATION_TYPE) || subject.onwardDelegation !== false) {
      throw invalid('not a CAWG delegation credential without onward delegation')
    }
    const issuer = String(vc.issuer ?? '')
    const proofs = verifyProofs(vc)
    const signers = proofs.map((p) => didOfVm(p.verificationMethod))
    const byIssuer = signers.length >= 1 && signers[0] === issuer && (signers.length === 1 || (signers.length === 2 && signers[1] === this.didKey))
    if (!proofs.every((p) => p.valid) || !byIssuer) throw invalid('the delegation must be signed by its issuer (and at most this agent)')
    const now = Date.now()
    const from = Date.parse(String(vc.validFrom ?? ''))
    const until = Date.parse(String(vc.validUntil ?? ''))
    if (!(from <= now) || !(until >= now)) throw invalid('the delegation is not valid now')
    const held = subject.scope as Scope
    if (!held || !permits(held, d.scope)) {
      throw new Refusal(
        problem.outOfScope,
        `the delegation covers ${held?.production} for ${held?.uses?.join(', ')}, not ${d.scope.production} for ${d.scope.uses.join(', ')}`
      )
    }
    if (!msg.assertions?.some((a) => a.label === DELEGATION_LABEL)) throw invalid('`cawg.delegation` is not announced')
  }

  private checkConsent(view: RequestView) {
    const tampered = (e: string) => new Refusal(problem.consentTampered, e)
    const credential = view.consent as Json
    const issuer = String(credential.issuer ?? '')
    const proofs = verifyProofs(credential)
    if (!proofs.length || !proofs.every((p) => p.valid) || !proofs.some((p) => didOfVm(p.verificationMethod) === issuer)) {
      throw tampered('the consent credential has no valid issuer proof')
    }
    const subject = String(subjectOf(credential).id ?? '')
    const principal = view.delegationRequest?.principal
    if (view.mode === 'delegated' && principal) {
      // An agent consents for its principal, within the delegation.
      if (subject.toLowerCase() !== principal.toLowerCase()) {
        throw new Refusal(problem.emailMismatch, `the consent names ${subject}, not the principal ${principal}`)
      }
      const evidence = Array.isArray(credential.evidence) ? (credential.evidence as Json[]) : []
      const held = evidence.find((e) => e.type === DELEGATION_EVIDENCE)?.delegationCredential as Json | undefined
      if (!held) throw tampered('the consent does not carry the delegation as evidence')
      if (subjectOf(held).id !== this.didKey) throw tampered("the consent's evidence is not a delegation to this agent")
      const scope = (subjectOf(held).scope ?? {}) as Scope
      if (subjectOf(credential).consentDomain !== scope.domain) throw new Refusal(problem.outOfScope, 'the consent is for another domain than the delegation')
      const granted = scope.uses ?? []
      const uses = consentUses(credential)
      if (!uses.length || !uses.every((u) => granted.includes(u))) {
        throw new Refusal(problem.outOfScope, `the consent allows ${uses.join(', ')} but the delegation covers ${granted.join(', ')}`)
      }
    } else {
      const email = subject.startsWith('mailto:') ? subject.slice('mailto:'.length).toLowerCase() : undefined
      if (!email || !this.emails.some((e) => e.toLowerCase() === email)) {
        throw new Refusal(problem.emailMismatch, `the consent names ${subject}, not this wallet's certificate (${this.emails.join(', ')})`)
      }
    }
    if (!view.assertions.some((a) => a.label === 'cawg.consent')) throw tampered('consent is attached but `cawg.consent` is not announced')
    if (view.agreement) {
      const digest = privateTermsDigest(view.agreement.salt, view.agreement.agreement)
      const claimed = (subjectOf(credential).privateTermsDigest as Json | undefined)?.digest
      if (claimed !== digest) throw tampered("the private agreement does not match the credential's privateTermsDigest")
    }
  }

  /** The delegation credential this wallet issues for a `delegate` request, with its proof. */
  private issueDelegation(msg: CawgRequestMessage): Json {
    const d = msg.delegation as DelegationRequest
    const email = this.emails[0]
    if (!email) throw new Error("this wallet's certificate has no email")
    const credential: Json = {
      '@context': ['https://www.w3.org/ns/credentials/v2', DELEGATION_CONTEXT],
      type: ['VerifiableCredential', DELEGATION_TYPE],
      id: `urn:uuid:${randomUUID()}`,
      issuer: this.didKey,
      validFrom: d.valid_from,
      validUntil: d.valid_until,
      credentialSubject: { id: d.agent, principal: `mailto:${email}`, scope: d.scope, onwardDelegation: false },
      credentialStatus: {
        id: `${d.status.statusListCredential}#${d.status.statusListIndex}`,
        type: 'BitstringStatusListEntry',
        statusPurpose: 'revocation',
        statusListIndex: d.status.statusListIndex,
        statusListCredential: d.status.statusListCredential,
      },
      evidence: [{ type: 'CawgSignoffRequest', request: msg.id, challenge: msg.challenge }],
    }
    return addProof(credential, this.config.key)
  }

  // ------------------------------------------------------------ sending

  private plaintext(type: string, body: Json, thid: string, attachments?: DidCommV2PlaintextMessage['attachments']) {
    const msg: DidCommV2PlaintextMessage = { id: randomUUID(), type, thid, created_time: unixNow(), body }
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
