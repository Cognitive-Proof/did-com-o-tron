// CAWG Certificate Enrollment 1.0, wallet side, for Credo (DIDComm v2 only): the messages, a module that queues
// what the CA sends, and the check of the issued chain. The exchange itself is driven by the caller (see
// ../enroll.ts), one step at a time, as a wallet's screens would.
//
// Spec: ca-example-cawg/docs/cawg-cert-enroll-1.0.md; this CA: ca-example-cawg/docs/wallet-integration.md.
import { randomUUID } from 'node:crypto'

import type { Agent, AgentContext, DependencyManager, Module } from '@credo-ts/core'
import {
  type DidCommAttachment,
  type DidCommConnectionRecord,
  DidCommEventTypes,
  DidCommFeatureRegistry,
  DidCommMessage,
  type DidCommMessageHandler,
  DidCommMessageHandlerRegistry,
  type DidCommMessageProcessedEvent,
  DidCommMessageSender,
  DidCommProtocol,
  type DidCommV2PlaintextMessage,
  getOutboundDidCommMessageContext,
  parseMessageType,
} from '@credo-ts/didcomm'
import * as x509 from '@peculiar/x509'

import { b64url, type Ed25519Key, sha256 } from './codec.js'
import { CawgOutboundMessage, PROBLEM_REPORT } from './messages.js'
import { attachProof, PRIOR_PROOF_ID, PROOF_ID } from './proof.js'

x509.cryptoProvider.set(globalThis.crypto)

export const PIURI = 'https://cawg.io/protocols/cawg-cert-enroll/1.0'
export const TYPES = {
  request: `${PIURI}/request`,
  challenge: `${PIURI}/challenge`,
  response: `${PIURI}/response`,
  status: `${PIURI}/status`,
  issue: `${PIURI}/issue`,
  ack: `${PIURI}/ack`,
  revoke: `${PIURI}/revoke`,
} as const
export const STATEMENT_TYPE = `${PIURI}/proof`
export const GOAL_CODE = 'cawg.cert-enroll'
export const WRONG_CODE = 'e.m.msg.cawg-cert-enroll.proofing-failed'
export const CHAIN_MISMATCH = 'e.p.msg.cawg-cert-enroll.chain-mismatch'
const EKU_DOCUMENT_SIGNING = '1.3.6.1.5.5.7.3.36'

abstract class InboundMessage extends DidCommMessage {
  constructor() {
    super()
    Object.assign(this, { supportedDidCommVersions: ['v2'] })
  }

  attachment(id: string): DidCommAttachment | undefined {
    return this.appendedAttachments?.find((a) => a.id === id)
  }
}

const inbound = (uri: string) =>
  class extends InboundMessage {
    static readonly type = parseMessageType(uri)
    constructor() {
      super()
      ;(this as { type: string }).type = uri
    }
  }

export class ChallengeMessage extends inbound(TYPES.challenge) {
  declare nonce: string
  declare method: string
  declare alg?: string[]
  declare sent_to?: string
}
export class StatusMessage extends inbound(TYPES.status) {
  declare state: string
  declare fingerprint?: string
}
export class IssueMessage extends inbound(TYPES.issue) {
  declare serial: string
  declare not_after: string
  declare assurance?: string
}
export class AckMessage extends inbound(TYPES.ack) {
  declare serial: string
  declare status?: string
}

/** What the CA sent: one of its messages, or a problem report. */
export type Received =
  | { kind: 'challenge'; message: ChallengeMessage }
  | { kind: 'status'; message: StatusMessage }
  | { kind: 'issue'; message: IssueMessage }
  | { kind: 'ack'; message: AckMessage }
  | { kind: 'problem'; code: string; comment: string }

export class CertEnrollModule implements Module {
  private readonly ready: Received[] = []
  private readonly waiting: ((r: Received) => void)[] = []

  register(dependencyManager: DependencyManager) {
    dependencyManager.registerInstance(CertEnrollModule, this)
  }

  async initialize(agentContext: AgentContext) {
    const queue = (kind: 'challenge' | 'status' | 'issue' | 'ack') => async (ctx: { message: unknown }) =>
      void this.push({ kind, message: ctx.message } as Received)
    const handlers: DidCommMessageHandler[] = [
      { supportedMessages: [ChallengeMessage], handle: queue('challenge') },
      { supportedMessages: [StatusMessage], handle: queue('status') },
      { supportedMessages: [IssueMessage], handle: queue('issue') },
      { supportedMessages: [AckMessage], handle: queue('ack') },
    ]
    agentContext.dependencyManager.resolve(DidCommMessageHandlerRegistry).registerMessageHandlers(handlers)
    agentContext.dependencyManager
      .resolve(DidCommFeatureRegistry)
      .register(new DidCommProtocol({ id: PIURI, roles: ['applicant'] }))
  }

  /** Problem reports come through Credo's own handler: call after `agent.initialize()`. */
  watch(agent: Agent) {
    agent.events.on<DidCommMessageProcessedEvent>(DidCommEventTypes.DidCommMessageProcessed, ({ payload }) => {
      const m = payload.message as DidCommMessage & { code?: string; comment?: string; description?: { code?: string; en?: string } }
      if (m.type !== PROBLEM_REPORT) return
      this.push({ kind: 'problem', code: m.code ?? m.description?.code ?? 'unknown', comment: m.comment ?? m.description?.en ?? '' })
    })
  }

  private push(r: Received) {
    const next = this.waiting.shift()
    if (next) next(r)
    else this.ready.push(r)
  }

  /** The CA's next message, within `ms`. */
  next(ms: number): Promise<Received> {
    const r = this.ready.shift()
    if (r) return Promise.resolve(r)
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiting.splice(this.waiting.indexOf(take), 1)
        reject(new Error(`nothing from the CA in ${ms / 1000} s`))
      }, ms)
      const take = (value: Received) => {
        clearTimeout(timer)
        resolve(value)
      }
      this.waiting.push(take)
    })
  }

  /** Sends `msg` on `connection`, addressed to the CA, with proofs by `proofKeys` (`proof` first, then
   *  `prior-proof`). Returns the message as sent. */
  async send(
    agent: Agent,
    connection: DidCommConnectionRecord,
    msg: Omit<DidCommV2PlaintextMessage, 'id' | 'from' | 'to'> & { type: string; id?: string },
    proofKeys: Ed25519Key[] = []
  ): Promise<DidCommV2PlaintextMessage> {
    if (!connection.did || !connection.theirDid) throw new Error('connection has no DIDs')
    let addressed: DidCommV2PlaintextMessage = {
      id: randomUUID(),
      created_time: Math.floor(Date.now() / 1000),
      ...msg,
      from: connection.did,
      to: [connection.theirDid],
    }
    proofKeys.forEach((key, n) => {
      addressed = attachProof(addressed, key, STATEMENT_TYPE, n === 0 ? PROOF_ID : PRIOR_PROOF_ID)
    })
    const outbound = await getOutboundDidCommMessageContext(agent.context, {
      connectionRecord: connection,
      message: new CawgOutboundMessage(addressed),
    })
    await agent.context.dependencyManager.resolve(DidCommMessageSender).sendMessage(outbound)
    return addressed
  }
}

/** A PKCS#10 request for `keys` (an Ed25519 WebCrypto key pair), signed by it. */
export async function csr(keys: CryptoKeyPair, commonName: string): Promise<Uint8Array> {
  const request = await x509.Pkcs10CertificateRequestGenerator.create({
    name: [{ '2.5.4.3': [commonName] }],
    keys,
    signingAlgorithm: { name: 'Ed25519' },
  })
  return new Uint8Array(request.rawData)
}

/** The CA's 8 characters: those after `did:key:z6Mk` in the key's did:key. */
export const fingerprintOf = (didKey: string) => didKey.slice('did:key:z6Mk'.length, 'did:key:z6Mk'.length + 8)

export interface ChainExpectations {
  /** The key the certificate must be for. */
  publicKey: Uint8Array
  /** The email the certificate must name (participant). */
  email: string
  /** base64url(SHA-256(DER)) of the roots this wallet trusts. */
  acceptedRoots: string[]
  now?: Date
}

/** The checks a wallet makes before `ack` (wallet-integration.md, "Check the chain before acking"). Returns the
 *  leaf; throws with the reason otherwise. */
export async function checkChain(chainPem: string, expect: ChainExpectations): Promise<x509.X509Certificate> {
  const certs = x509.PemConverter.decode(chainPem).map((der) => new x509.X509Certificate(der))
  if (certs.length < 2) throw new Error(`the chain has ${certs.length} certificate(s); expected the leaf and the root`)
  const now = expect.now ?? new Date()

  // 1. It builds to the root, is in date, and the root is pinned.
  for (const [n, cert] of certs.entries()) {
    const issuer = certs[n + 1] ?? cert
    if (!(await cert.verify({ publicKey: issuer.publicKey, date: now }))) {
      throw new Error(`certificate ${n} (${cert.subject}) is not signed by ${issuer.subject}, or is out of date`)
    }
  }
  const root = certs[certs.length - 1]
  const rootFingerprint = b64url(sha256(new Uint8Array(root.rawData)))
  if (!expect.acceptedRoots.includes(rootFingerprint)) throw new Error(`the root ${rootFingerprint} is not a trusted root`)

  // 2. The leaf's key is the wallet's key.
  const leaf = certs[0]
  const spki = new Uint8Array(leaf.publicKey.rawData)
  if (b64url(spki.slice(-32)) !== b64url(expect.publicKey)) throw new Error("the certificate is not for this wallet's key")

  // 3. digitalSignature, documentSigning, not a CA.
  const usage = leaf.getExtension(x509.KeyUsagesExtension)
  if (!usage || !(usage.usages & x509.KeyUsageFlags.digitalSignature)) throw new Error('the certificate lacks digitalSignature')
  const eku = leaf.getExtension(x509.ExtendedKeyUsageExtension)
  if (!eku?.usages.map(String).includes(EKU_DOCUMENT_SIGNING)) throw new Error('the certificate lacks the documentSigning EKU')
  if (leaf.getExtension(x509.BasicConstraintsExtension)?.ca) throw new Error('the certificate is a CA')

  // 4. The SAN is the email.
  const emails = (leaf.getExtension(x509.SubjectAlternativeNameExtension)?.names.items ?? [])
    .filter((n) => n.type === 'email')
    .map((n) => n.value)
  if (emails.length !== 1 || emails[0] !== expect.email) {
    throw new Error(`the certificate's email is ${JSON.stringify(emails)}, not ${expect.email}`)
  }
  return leaf
}
