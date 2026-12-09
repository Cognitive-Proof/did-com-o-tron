// A Credo-ts wallet getting a CAWG certificate from ca-example-cawg (the "NotSSL Example" CA) over DIDComm v2,
// as a phone wallet would: an Out-of-Band 2.0 invitation, one WebSocket kept open, authcrypt, a did:peer DID.
// The script also plays the person, through the CA's HTTP API: it verifies the email on the site, reads the
// emailed codes from the CA's outbox and confirms the fingerprint.
//
//   npm run enroll                     both flows
//   npm run enroll -- email-code       public invitation; a wrong code first, then the right one
//   npm run enroll -- enrollment       web enrollment: verify the email, then confirm the fingerprint
//
// CA_ORIGIN (default http://localhost:4011) is where the CA runs. Prints a line per check; exits 0 if all pass.
import { webcrypto } from 'node:crypto'

import { DidCommTrustPingEventTypes, type TrustPingResponseReceivedEvent } from '@credo-ts/didcomm'

import { makeAgent } from './agent.js'
import {
  CHAIN_MISMATCH,
  CertEnrollModule,
  checkChain,
  csr,
  fingerprintOf,
  GOAL_CODE,
  type Received,
  TYPES,
  WRONG_CODE,
} from './cawg/certEnroll.js'
import { b64, Ed25519Key } from './cawg/codec.js'
import { Checks, Requester } from './lib.js'

const ca = new Requester(process.env.CA_ORIGIN ?? 'http://localhost:4011')
const checks = new Checks()
const REPLY_MS = 30_000
const CONFIRM_MS = 15 * 60_000

type Flow = 'email-code' | 'enrollment'
const flows: Flow[] = process.argv[2] ? [process.argv[2] as Flow] : ['email-code', 'enrollment']
if (!flows.every((f) => f === 'email-code' || f === 'enrollment')) {
  console.error('usage: npm run enroll -- [email-code | enrollment]')
  process.exit(2)
}

const { root_fingerprint: pinnedRoot } = await ca.ok<{ root_fingerprint: string }>('/api/ca')
console.log(`CA ${ca.origin}, root ${pinnedRoot}`)

/** The newest code emailed to `email` that isn't `not`. */
async function emailedCode(email: string, not?: string): Promise<string> {
  for (let n = 0; n < 20; n++) {
    const outbox = await ca.ok<{ to: string; body: string }[]>('/api/outbox')
    const code = outbox.filter((e) => e.to === email).map((e) => e.body.match(/\b(\d{6})\b/)?.[1])[0]
    if (code && code !== not) return code
    await new Promise((r) => setTimeout(r, 250))
  }
  throw new Error(`no code emailed to ${email}`)
}

async function enroll(flow: Flow) {
  console.log(`\n== ${flow}`)
  const email = `credo-${flow}-${Date.now()}@example.com`

  // The person's side on the website, for a web enrollment.
  let enrollmentId: string | undefined
  let invitationUrl: string
  if (flow === 'enrollment') {
    ;({ id: enrollmentId } = await ca.ok<{ id: string }>('/api/enrollments', { json: { email } }))
    await ca.ok(`/api/enrollments/${enrollmentId}/code`, { json: { code: await emailedCode(email) } })
    ;({ url: invitationUrl } = await ca.ok<{ url: string }>(`/api/enrollments/${enrollmentId}/invitation`, { method: 'POST' }))
  } else {
    ;({ url: invitationUrl } = await ca.ok<{ url: string }>('/api/invitations', { method: 'POST' }))
  }

  // The key to certify: Ed25519, a fresh one per enrollment (a key is certified for one identity).
  const keys = (await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair
  const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64')
  const key = Ed25519Key.fromPem(`-----BEGIN PRIVATE KEY-----\n${pkcs8}\n-----END PRIVATE KEY-----\n`)

  const module = new CertEnrollModule()
  const agent = makeAgent(`credo-enroll-${flow}`, { cawgCertEnroll: module })
  await agent.initialize()
  module.watch(agent)
  try {
    // Accept the invitation, then open the WebSocket with a ping that asks for return routing: the CA sends
    // status and issue on that socket only.
    const { outOfBandRecord, connectionRecord } = await agent.didcomm.oob.receiveInvitationFromUrl(invitationUrl, {
      label: 'Credo wallet',
    })
    const invitation = outOfBandRecord.outOfBandInvitation
    checks.check(invitation.goalCode === GOAL_CODE, `the invitation's goal code is ${GOAL_CODE}`, invitation.goalCode)
    if (!connectionRecord) throw new Error('no connection from the invitation')
    console.log(`  wallet DID ${connectionRecord.did?.slice(0, 40)}…, key ${key.didKey}`)
    const pong = new Promise<void>((ok, fail) => {
      agent.events.on<TrustPingResponseReceivedEvent>(DidCommTrustPingEventTypes.DidCommTrustPingResponseReceivedEvent, () => ok())
      setTimeout(() => fail(new Error('no ping response in 10 s')), 10_000)
    })
    await agent.didcomm.connections.sendPing(connectionRecord.id, { responseRequested: true, withReturnRouting: true })
    await pong
    checks.check(true, 'connected over a WebSocket (trust ping answered)')

    // request
    const request = await module.send(agent, connectionRecord, {
      type: TYPES.request,
      pthid: invitation.id,
      body: {
        profile: 'participant',
        identifier: `mailto:${email}`,
        key: key.didKey,
        proofing: flow === 'enrollment' ? ['enrollment', 'email-code'] : ['email-code'],
      },
      attachments: [
        { id: 'csr', media_type: 'application/pkcs10', data: { base64: b64(await csr(keys, `mailto:${email}`)) } },
      ],
    })
    const thid = request.id

    // challenge
    const challenge = await expectKind(module.next(REPLY_MS), 'challenge')
    checks.check(challenge.message.method === flow, `the CA chose method ${flow}`, challenge.message.method)
    const respond = (extra: Record<string, unknown> = {}) =>
      module.send(agent, connectionRecord, { type: TYPES.response, thid, body: { nonce: challenge.message.nonce, ...extra } }, [key])

    let issued: Extract<Received, { kind: 'issue' }> | undefined
    if (flow === 'email-code') {
      checks.check(challenge.message.sent_to === email, 'the code was sent to the email asked for', challenge.message.sent_to)
      const code = await emailedCode(email)
      // A wrong code first: the CA answers with a problem report the wallet can retry after.
      await respond({ code: code === '000000' ? '111111' : '000000' })
      const wrong = await module.next(REPLY_MS)
      checks.check(wrong.kind === 'problem' && wrong.code === WRONG_CODE, 'a wrong code is refused, with a retry allowed', wrong)
      await respond({ code })
      issued = await expectKind(module.next(REPLY_MS), 'issue')
    } else {
      await respond()
      const status = await expectKind(module.next(REPLY_MS), 'status')
      const fingerprint = status.message.fingerprint ?? ''
      console.log(`\n      ┌──────────┐\n      │ ${fingerprint} │   compare with the website, then confirm there\n      └──────────┘\n`)
      checks.check(fingerprint === fingerprintOf(key.didKey), "the fingerprint is the CA's 8 characters of our key", fingerprint)
      const page = await ca.ok<{ fingerprint?: string; step: string }>(`/api/enrollments/${enrollmentId}`)
      checks.check(page.fingerprint === fingerprint && page.step === 'confirm', 'the website shows the same fingerprint', page)
      await ca.ok(`/api/enrollments/${enrollmentId}/confirm`, { json: { fingerprint } })
      issued = await expectKind(module.next(CONFIRM_MS), 'issue')
    }

    // issue: check the chain, then ack (or refuse it with a problem report)
    const chain = issued.message.attachment('chain')?.data.base64
    if (!chain) throw new Error('the issue message has no chain')
    const chainPem = Buffer.from(chain, 'base64').toString('utf8')
    try {
      const leaf = await checkChain(chainPem, { publicKey: key.publicKey, email, acceptedRoots: [pinnedRoot] })
      checks.check(true, `the chain checks out: ${leaf.subject || '(no subject)'}, until ${leaf.notAfter.toISOString().slice(0, 10)}`)
    } catch (error) {
      checks.check(false, 'the chain checks out', (error as Error).message)
      await module.send(agent, connectionRecord, {
        type: 'https://didcomm.org/report-problem/2.0/problem-report',
        pthid: thid,
        body: { code: CHAIN_MISMATCH, comment: (error as Error).message },
      })
      return
    }
    await module.send(agent, connectionRecord, { type: TYPES.ack, thid, body: { serial: issued.message.serial } })

    // The CA's records: the certificate is listed (and, for a web enrollment, the page says issued).
    await new Promise((r) => setTimeout(r, 500))
    const list = await ca.ok<{ serial: string }[]>('/api/certificates')
    checks.check(list.some((c) => c.serial === issued.message.serial), `the CA lists certificate ${issued.message.serial}`)
    if (enrollmentId) {
      const page = await ca.ok<{ step: string }>(`/api/enrollments/${enrollmentId}`)
      checks.check(page.step === 'issued', 'the website shows the certificate issued', page.step)
    }
  } catch (error) {
    checks.check(false, `${flow} enrollment`, (error as Error).message)
  } finally {
    await agent.shutdown()
  }
}

async function expectKind<K extends Received['kind']>(next: Promise<Received>, kind: K): Promise<Extract<Received, { kind: K }>> {
  const r = await next
  if (r.kind === kind) return r as Extract<Received, { kind: K }>
  throw new Error(r.kind === 'problem' ? `the CA refused: ${r.code}: ${r.comment}` : `expected ${kind}, got ${r.kind}`)
}

for (const flow of flows) await enroll(flow)
console.log(checks.passed ? '\nall checks passed' : '\nsome checks FAILED')
process.exit(checks.passed ? 0 : 1)
