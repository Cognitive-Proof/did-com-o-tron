// CAWG Sign-off, direct mode, with a Credo-ts wallet: uploads an asset to
// did-com-o-tron, asks for a sign-off (optionally with an editorial consent
// to cosign), accepts the invitation as the participant, and runs the
// exchange to the `ack`. Writes the signed asset next to the input.
//
//   npm run signoff -- [--server http://localhost:8080] [--asset ../../fixtures/sample.jpg]
//                      [--consent [email]] [--decline] [--out FILE]
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

import { DidCommTrustPingEventTypes, type TrustPingResponseReceivedEvent } from '@credo-ts/didcomm'

import { makeAgent } from './agent.js'
import { CawgSignoffModule, watchAgent } from './cawg/CawgSignoffModule.js'
import { Ed25519Key } from './cawg/codec.js'

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
const { values } = parseArgs({
  options: {
    server: { type: 'string', default: 'http://localhost:8080' },
    asset: { type: 'string', default: join(repo, 'fixtures/sample.jpg') },
    consent: { type: 'string' },
    'with-consent': { type: 'boolean', default: false },
    decline: { type: 'boolean', default: false },
    out: { type: 'string' },
    pki: { type: 'string', default: join(repo, 'pki') },
  },
})
const server = values.server!.replace(/\/$/, '')

const pemBlocks = (pem: string) =>
  [...pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g)].map((m) => new Uint8Array(Buffer.from(m[1].replace(/\s+/g, ''), 'base64')))

const key = Ed25519Key.fromPem(readFileSync(join(values.pki!, 'participant.key'), 'utf8'))
const chain = pemBlocks(readFileSync(join(values.pki!, 'participant.chain.pem'), 'utf8'))
const [root] = pemBlocks(readFileSync(join(values.pki!, 'cawg-root.pem'), 'utf8'))

async function api(path: string, init?: RequestInit) {
  const res = await fetch(`${server}${path}`, init)
  if (!res.ok) throw new Error(`${init?.method ?? 'GET'} ${path}: ${res.status} ${await res.text()}`)
  return res
}

// 1. The requester side: upload the asset and ask for a sign-off.
const form = new FormData()
form.append('file', new Blob([readFileSync(values.asset!)], { type: 'image/jpeg' }), 'asset.jpg')
const { session_id: session } = (await (await api('/api/sessions', { method: 'POST', body: form })).json()) as { session_id: string }
const email = values.consent ?? (values['with-consent'] ? 'participant@example.com' : undefined)
const options = email
  ? {
      consent: {
        template: 'editorial-release',
        subject_email: email,
        public: { territory: 'GB', permittedUses: ['editorial', 'archival'] },
        private: { fee: '750.00', engagement: 'Portrait session' },
      },
    }
  : {}
const { invitation_url } = (await (
  await api(`/api/sessions/${session}/signoff`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(options) })
).json()) as { invitation_url: string }
console.log(`session ${session}${email ? `, consent for ${email}` : ''}`)

// 2. The wallet: a Credo agent with the CAWG Sign-off module.
const cawg = new CawgSignoffModule({
  key,
  chain,
  root,
  approve: (request) => {
    console.log(`  approve? ${request.purpose} (${request.asset?.format}, ${request.assertions.map((a) => a.label).join(', ')})`)
    return !values.decline
  },
  observer: (line) => console.log(`  wallet: ${line}`),
})
const agent = makeAgent('credo-signoff', { cawgSignoff: cawg })
await agent.initialize()
watchAgent(agent, cawg.service)
console.log(`wallet did:key ${key.didKey} (${cawg.service.emails.join(', ')})`)

const { outOfBandRecord, connectionRecord } = await agent.didcomm.oob.receiveInvitationFromUrl(invitation_url, { label: 'Credo CAWG wallet' })
if (!connectionRecord) throw new Error('no connection from the invitation')
cawg.service.expectInvitation(connectionRecord.id, outOfBandRecord.outOfBandInvitation.id)

// The WebSocket stays open after the ping, so did-com-o-tron can push the
// request and sign-request on it.
const pong = new Promise<void>((ok, fail) => {
  agent.events.on<TrustPingResponseReceivedEvent>(DidCommTrustPingEventTypes.DidCommTrustPingResponseReceivedEvent, () => ok())
  setTimeout(() => fail(new Error('no ping response in 10 s')), 10_000)
})
await agent.didcomm.connections.sendPing(connectionRecord.id, { responseRequested: true, withReturnRouting: true })
await pong
console.log('connected over DIDComm v2')

const outcome = await Promise.race([
  cawg.service.nextResult(),
  new Promise<never>((_, fail) => setTimeout(() => fail(new Error('no outcome in 60 s')), 60_000)),
])
console.log('outcome', outcome)

let code = outcome.status === 'signed' || (values.decline && outcome.status === 'declined') ? 0 : 1
if (outcome.status === 'signed') {
  const signed = new Uint8Array(await (await api(`/api/sessions/${session}/asset`)).arrayBuffer())
  const out = values.out ?? join(repo, 'out', `credo-signoff-${session}.jpg`)
  writeFileSync(out, signed)
  console.log(`signed asset: ${out} (${signed.length} bytes)`)
}
await agent.shutdown()
process.exit(code)
