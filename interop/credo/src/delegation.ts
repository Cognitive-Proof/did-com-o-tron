// CAWG Sign-off delegation flows with Credo wallets against did-com-o-tron.
//
//   npm run delegation -- flow2 [--server URL]   the participant grants did-com-o-tron a delegation,
//                                                 assets are signed under it (notices), the participant
//                                                 revokes it, and did-com-o-tron refuses to sign again;
//                                                 a second grant is revoked from did-com-o-tron's side
//   npm run delegation -- flow3 [--server URL]   the participant grants a remote agent (a second Credo
//                                                 wallet); the agent signs twice (countersigning the
//                                                 delegation once), gives consent within the grant, and
//                                                 another wallet can't answer for the agent
//
// Each step prints ok/FAIL; the exit code is 0 only if all passed.
import { createHash } from 'node:crypto'
import { parseArgs } from 'node:util'

import { b64url } from './cawg/codec.js'
import { verifyProofs, didOfVm } from './cawg/vc.js'
import { Checks, Requester, startWallet, type Wallet } from './lib.js'

const { values, positionals } = parseArgs({ allowPositionals: true, options: { server: { type: 'string', default: 'http://localhost:8080' } } })
const flow = positionals[0]
if (flow !== 'flow2' && flow !== 'flow3') {
  console.error('usage: npm run delegation -- flow2|flow3 [--server URL]')
  process.exit(2)
}
const api = new Requester(values.server!.replace(/\/$/, ''))
const checks = new Checks()
const SHOOT = 'urn:example:production:summer-shoot'
const sha = (b: Uint8Array) => b64url(createHash('sha256').update(b).digest())

type Json = Record<string, any>

/** Runs a grant exchange: did-com-o-tron asks `principal` for a delegation. */
async function grant(principal: Wallet, form: Json) {
  const view = await api.ok<Json>('/api/grants', { json: form })
  await principal.accept(view.invitation.invitation_url)
  const outcome = await principal.result()
  if (outcome.status !== 'granted') throw new Error(`expected a grant, got ${JSON.stringify(outcome)}`)
  return outcome
}

const grantDetail = (id: string) => api.ok<Json>(`/api/grants/${id}`)
const signers = (vc: Json) => verifyProofs(vc).map((p) => (p.valid ? didOfVm(p.verificationMethod) : `invalid:${p.verificationMethod}`))

async function flow2() {
  const principal = await startWallet('participant', 'participant')
  try {
    console.log('\n-- the participant grants did-com-o-tron a delegation')
    const { grantId, credential } = await grant(principal, { production: SHOOT, uses: ['editorial', 'social'], days: 30 })
    const subject = credential.credentialSubject as Json
    checks.check(credential.issuer === principal.service.didKey, 'issued by the participant’s did:key')
    checks.check(subject.principal === 'mailto:participant@example.com' && subject.scope.production === SHOOT, 'principal and scope as asked')
    const proofSigners = signers(credential)
    checks.check(proofSigners.length === 2 && proofSigners[0] === principal.service.didKey && proofSigners[1] === subject.id, 'proofs by the participant, then the agent', proofSigners)

    console.log('\n-- assets are signed under the grant')
    for (const uses of [['editorial'], ['social'], ['editorial', 'social']]) {
      const session = await api.upload()
      const res = await api.call(`/api/sessions/${session}/sign-under-grant`, { json: { grant_id: grantId, production: SHOOT, uses, roles: ['cawg.creator'] } })
      const view = (await res.json()) as Json
      checks.check(res.status === 200 && view.delegation?.valid === true, `signed under the grant for ${uses.join(' + ')}`, view)
      const event = await principal.event()
      const signed = await api.asset(session)
      checks.check(
        event.kind === 'notice' && event.grantId === grantId && event.manifestLabel === view.inspection?.active_manifest && event.assetSha256 === sha(signed),
        'the participant got a notice naming that asset',
        event
      )
    }

    console.log('\n-- the participant revokes it')
    await principal.revoke(grantId, 'changed my mind')
    const detail = await grantDetail(grantId)
    checks.check(detail.grant.status === 'revoked' && detail.grant.revoked_by === 'principal' && detail.grant.revoke_reason === 'changed my mind', 'revoked by the principal', detail.grant)
    const refused = await api.call(`/api/sessions/${await api.upload()}/sign-under-grant`, { json: { grant_id: grantId, production: SHOOT, uses: ['editorial'] } })
    checks.check(refused.status === 403 && (await refused.text()).includes('delegation-revoked'), 'signing under it is refused')

    console.log('\n-- a second grant is revoked from did-com-o-tron')
    const second = await grant(principal, { production: SHOOT, uses: ['editorial'], days: 7 })
    await api.ok(`/api/grants/${second.grantId}/revoke`, { json: { reason: 'shoot cancelled' } })
    const event = await principal.event()
    checks.check(event.kind === 'revoked' && event.grantId === second.grantId && event.reason === 'shoot cancelled', 'the participant is told it was revoked', event)
  } finally {
    await principal.shutdown()
  }
}

async function flow3() {
  const principal = await startWallet('participant', 'participant')
  const agent = await startWallet('agent', 'remote-agent')
  const imposter = await startWallet('imposter', 'participant')
  try {
    console.log('\n-- the participant grants the remote agent a delegation')
    const { grantId, credential } = await grant(principal, { agent: agent.service.didKey, production: SHOOT, uses: ['editorial', 'archival'], days: 30 })
    checks.check((credential.credentialSubject as Json).id === agent.service.didKey, 'the delegation is to the agent’s did:key')
    checks.check(signers(credential).join() === principal.service.didKey, 'only the participant has signed it so far', signers(credential))

    const delegated = (uses: string[], extra: Json = {}) => ({ delegated: { grant_id: grantId, production: SHOOT, uses }, ...extra })
    const runAgent = async (wallet: Wallet, options: Json) => {
      const session = await api.upload()
      const view = await api.ok<Json>(`/api/sessions/${session}/signoff`, { json: options })
      await wallet.accept(view.invitation_url)
      return { session, outcome: await wallet.result() }
    }

    for (const round of [1, 2]) {
      console.log(`\n-- the agent signs under the grant (${round})`)
      const { session, outcome } = await runAgent(agent, delegated(['editorial']))
      checks.check(outcome.status === 'signed' && outcome.grantId === grantId, 'signed, acked with the grant id', outcome)
      const view = await api.ok<Json>(`/api/sessions/${session}`)
      checks.check(view.inspection?.validation_state === 'Trusted' && view.delegation?.valid === true, 'Trusted, delegation chain valid', view.delegation)
      checks.check(view.inspection?.identities?.[0]?.emails?.[0] === 'agent@example.com', 'the identity is the agent’s certificate')
      const event = await principal.event()
      checks.check(event.kind === 'notice' && event.agent === agent.service.didKey, 'the participant got a notice naming the agent', event)
      const stored = signers((await grantDetail(grantId)).grant.credential)
      checks.check(stored.length === 2 && stored[1] === agent.service.didKey, 'the stored delegation is countersigned by the agent (once)', stored)
    }

    console.log('\n-- the agent gives consent within the grant')
    const consent = {
      consent: {
        template: 'editorial-release',
        subject_email: 'participant@example.com',
        public: { permittedUses: ['editorial'], territory: 'GB' },
        private: { fee: '300.00' },
      },
    }
    const withConsent = await runAgent(agent, delegated(['editorial'], consent))
    checks.check(withConsent.outcome.status === 'signed', 'signed with consent', withConsent.outcome)
    const view = await api.ok<Json>(`/api/sessions/${withConsent.session}`)
    checks.check(view.consent?.valid === true && view.delegation?.valid === true, 'consent and delegation both valid', { consent: view.consent?.valid, delegation: view.delegation?.valid })
    await principal.event()

    console.log('\n-- another wallet can’t answer for the agent')
    const wrong = await runAgent(imposter, delegated(['editorial']))
    checks.check(wrong.outcome.status === 'refused' && wrong.outcome.comment.includes('not to this agent'), 'the other wallet refuses: not to this agent', wrong.outcome)
  } finally {
    await Promise.all([principal.shutdown(), agent.shutdown(), imposter.shutdown()])
  }
}

try {
  await (flow === 'flow2' ? flow2() : flow3())
} catch (e) {
  checks.check(false, 'run', e instanceof Error ? e.message : String(e))
}
console.log(checks.passed ? '\nall passed' : '\nsome checks FAILED')
process.exit(checks.passed ? 0 : 1)
