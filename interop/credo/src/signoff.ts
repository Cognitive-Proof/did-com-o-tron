// CAWG Sign-off, direct mode, with a Credo-ts wallet: uploads an asset to
// did-com-o-tron, asks for a sign-off (optionally with an editorial consent
// to cosign), accepts the invitation as the participant, and runs the
// exchange to the `ack`. Writes the signed asset to out/.
//
//   npm run signoff -- [--server http://localhost:8080] [--asset FILE]
//                      [--with-consent | --consent EMAIL] [--decline] [--out FILE]
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseArgs } from 'node:util'

import { Requester, repo, startWallet } from './lib.js'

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
const api = new Requester(values.server!.replace(/\/$/, ''))

// 1. The requester side: upload the asset and ask for a sign-off.
const session = await api.upload(values.asset)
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
const { invitation_url } = await api.ok<{ invitation_url: string }>(`/api/sessions/${session}/signoff`, { json: options })
console.log(`session ${session}${email ? `, consent for ${email}` : ''}`)

// 2. The wallet: a Credo agent with the CAWG Sign-off module.
const wallet = await startWallet('wallet', 'participant', {
  pki: values.pki,
  approve: (request) => {
    console.log(`  approve? ${request.purpose} (${request.asset?.format}, ${request.assertions.map((a) => a.label).join(', ')})`)
    return !values.decline
  },
})
await wallet.accept(invitation_url)
console.log('connected over DIDComm v2')

const outcome = await wallet.result()
console.log('outcome', outcome)

const code = outcome.status === 'signed' || (values.decline && outcome.status === 'declined') ? 0 : 1
if (outcome.status === 'signed') {
  const signed = await api.asset(session)
  const out = values.out ?? join(repo, 'out', `credo-signoff-${session}.jpg`)
  writeFileSync(out, signed)
  console.log(`signed asset: ${out} (${signed.length} bytes)`)
}
await wallet.shutdown()
process.exit(code)
