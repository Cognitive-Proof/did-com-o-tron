// Checks the Citizen Card of the test vectors: its derived ecdsa-sd-2023 proof, and that it can't be changed.
//
//   node scripts/citizen_card.mjs <utopia-didcomm-kit, built> <utopia-citizenship> [--write <holder did:key>]
//
// --write makes a new card, with a new issuer key that isn't kept.
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const [kit, citizenship, write, holder] = process.argv.slice(2)
const load = (name) => import(pathToFileURL(path.resolve(kit, 'dist', name)).href)
const { signCredential, deriveCredential, verifyCredential } = await load('credentials.js')
const { createDocumentLoader, VC_V2 } = await load('documents.js')
const { loadIdentity } = await load('identity.js')

const CONTEXT = 'https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld'
const contexts = { [CONTEXT]: JSON.parse(readFileSync(path.join(citizenship, 'vocab/CitizenCard-v1.jsonld'), 'utf8')) }
const file = new URL('../docs/protocols/revision-3-vectors/citizen-card.json', import.meta.url)
const loaderFor = (issuer) => createDocumentLoader({ contexts, didDocuments: { [issuer.id]: issuer }, resolveDidWeb: false })

if (write === '--write') {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const { did, didDocument, signer } = await loadIdentity('https://citizens.example', { privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) })
  const documentLoader = loaderFor(didDocument)
  const full = await signCredential(
    {
      '@context': [VC_V2, CONTEXT],
      type: ['VerifiableCredential', 'CitizenCardCredential'],
      issuer: did,
      validFrom: '2026-12-01T00:00:00Z',
      validUntil: '2031-11-30T23:59:59Z',
      credentialStatus: { id: 'https://citizens.example/status/1#7', type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: 'https://citizens.example/status/1' },
      credentialSubject: { id: holder, citizen_number: 'UT-00000001', given_name: 'Ada', family_name: 'Example', birth_date: '1990-01-01', issue_date: '2026-12-01', expiry_date: '2031-11-30', issuing_authority: 'Utopia Citizenship Office', issuing_country: 'UT', self_declared: true },
    },
    { signer, documentLoader },
  )
  const card = await deriveCredential(full, ['/credentialSubject/given_name', '/credentialSubject/family_name'], documentLoader)
  writeFileSync(file, `${JSON.stringify({ issuer: didDocument, card }, null, 2)}\n`)
}

const { issuer, card } = JSON.parse(readFileSync(file, 'utf8'))
const check = (changed) => verifyCredential(changed, loaderFor(issuer))
assert.deepEqual(await check(card), { verified: true })
assert.deepEqual(Object.keys(card.credentialSubject).sort(), ['family_name', 'given_name', 'id'])
const subject = (change) => ({ ...card, credentialSubject: { ...card.credentialSubject, ...change } })
for (const changed of [subject({ given_name: 'Eve' }), subject({ id: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK' }), subject({ birth_date: '1990-01-01' }), { ...card, validUntil: '2040-01-01T00:00:00Z' }])
  assert.equal((await check(changed)).verified, false)
console.log(`PASS citizen-card, ${Buffer.byteLength(JSON.stringify(card))} bytes`)
