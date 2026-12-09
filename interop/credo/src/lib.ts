// Shared pieces of the interop scripts: the requester's HTTP API, and a
// Credo wallet with the CAWG Sign-off module holding one of the test PKI's
// certificates.
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { DidCommTrustPingEventTypes, type TrustPingResponseReceivedEvent } from '@credo-ts/didcomm'

import { makeAgent } from './agent.js'
import { CawgSignoffModule, watchAgent } from './cawg/CawgSignoffModule.js'
import type { CawgSignoffConfig, GrantEvent, Outcome } from './cawg/CawgSignoffService.js'
import { Ed25519Key } from './cawg/codec.js'

export const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')

export class Requester {
  constructor(readonly origin: string) {}

  async call(path: string, init?: RequestInit & { json?: unknown }) {
    const { json, ...rest } = init ?? {}
    const res = await fetch(`${this.origin}${path}`, {
      ...rest,
      ...(json !== undefined ? { method: rest.method ?? 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(json) } : {}),
    })
    return res
  }

  async ok<T = Record<string, unknown>>(path: string, init?: RequestInit & { json?: unknown }): Promise<T> {
    const res = await this.call(path, init)
    if (!res.ok) throw new Error(`${init?.method ?? (init?.json !== undefined ? 'POST' : 'GET')} ${path}: ${res.status} ${await res.text()}`)
    return (await res.json()) as T
  }

  async upload(file = join(repo, 'fixtures/sample.jpg')) {
    const form = new FormData()
    form.append('file', new Blob([readFileSync(file)], { type: 'image/jpeg' }), 'asset.jpg')
    const { session_id } = await this.ok<{ session_id: string }>('/api/sessions', { method: 'POST', body: form })
    return session_id
  }

  async asset(session: string) {
    const res = await this.call(`/api/sessions/${session}/asset`)
    if (!res.ok) throw new Error(`asset: ${res.status}`)
    return new Uint8Array(await res.arrayBuffer())
  }
}

const pemCerts = (pem: string) =>
  [...pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g)].map((m) => new Uint8Array(Buffer.from(m[1].replace(/\s+/g, ''), 'base64')))

/** A Credo wallet holding `pki/<cert>.{key,chain.pem}`. */
export async function startWallet(name: string, cert: string, options: Pick<CawgSignoffConfig, 'approve'> & { pki?: string } = {}) {
  const pki = options.pki ?? join(repo, 'pki')
  const cawg = new CawgSignoffModule({
    key: Ed25519Key.fromPem(readFileSync(join(pki, `${cert}.key`), 'utf8')),
    chain: pemCerts(readFileSync(join(pki, `${cert}.chain.pem`), 'utf8')),
    root: pemCerts(readFileSync(join(pki, 'cawg-root.pem'), 'utf8'))[0],
    approve: options.approve,
    observer: (line) => console.log(`  ${name}: ${line}`),
  })
  const agent = makeAgent(`credo-${name}`, { cawgSignoff: cawg })
  await agent.initialize()
  watchAgent(agent, cawg.service)
  const service = cawg.service
  console.log(`${name}: ${service.didKey} (${service.emails.join(', ')})`)

  return {
    agent,
    service,
    /** Accepts an invitation and opens the WebSocket (a ping with return
     *  routing), on which did-com-o-tron then pushes the request. */
    async accept(invitationUrl: string) {
      const { outOfBandRecord, connectionRecord } = await agent.didcomm.oob.receiveInvitationFromUrl(invitationUrl, { label: `Credo ${name}` })
      if (!connectionRecord) throw new Error('no connection from the invitation')
      service.expectInvitation(connectionRecord.id, outOfBandRecord.outOfBandInvitation.id)
      const pong = new Promise<void>((ok, fail) => {
        agent.events.on<TrustPingResponseReceivedEvent>(DidCommTrustPingEventTypes.DidCommTrustPingResponseReceivedEvent, () => ok())
        setTimeout(() => fail(new Error('no ping response in 10 s')), 10_000)
      })
      await agent.didcomm.connections.sendPing(connectionRecord.id, { responseRequested: true, withReturnRouting: true })
      await pong
      return connectionRecord
    },
    result: (ms = 60_000) => within(service.nextResult(), ms, 'no outcome'),
    event: (ms = 15_000) => within(service.nextEvent(), ms, 'no notice or revoke'),
    revoke: (grantId: string, reason?: string) => within(service.revoke(agent.context, grantId, reason), 15_000, 'no answer to revoke'),
    shutdown: () => agent.shutdown(),
  }
}

export type Wallet = Awaited<ReturnType<typeof startWallet>>

export function within<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  return Promise.race([p, new Promise<never>((_, fail) => setTimeout(() => fail(new Error(`${what} in ${ms / 1000} s`)), ms))])
}

/** Collects pass/fail lines; exits non-zero if any failed. */
export class Checks {
  private failed = 0
  check(ok: boolean, what: string, detail?: unknown) {
    if (!ok) this.failed++
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}${!ok && detail !== undefined ? `: ${typeof detail === 'string' ? detail : JSON.stringify(detail)}` : ''}`)
    return ok
  }
  get passed() {
    return this.failed === 0
  }
}

export type { GrantEvent, Outcome }
