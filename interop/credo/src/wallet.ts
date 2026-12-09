// Interop wallet: a Credo-ts (DIDComm v2) agent against did-com-o-tron.
//
//   npm run wallet -- '<invitation-url>'
import { DidCommTrustPingEventTypes, type TrustPingResponseReceivedEvent } from '@credo-ts/didcomm'

import { makeAgent } from './agent.js'

const url = process.argv[2]
if (!url) {
  console.error("usage: npm run wallet -- '<invitation-url>'")
  process.exit(2)
}

const agent = makeAgent('credo-wallet')
await agent.initialize()
const { connectionRecord } = await agent.didcomm.oob.receiveInvitationFromUrl(url, { label: 'Credo interop wallet' })
if (!connectionRecord) throw new Error('no connection from the invitation')
console.log('connection', connectionRecord.id, 'state', connectionRecord.state, 'version', connectionRecord.didcommVersion)
console.log('  our did  ', connectionRecord.did)
console.log('  their did', connectionRecord.theirDid)

const pong = new Promise<TrustPingResponseReceivedEvent>((resolve, reject) => {
  agent.events.on<TrustPingResponseReceivedEvent>(DidCommTrustPingEventTypes.DidCommTrustPingResponseReceivedEvent, resolve)
  setTimeout(() => reject(new Error('no ping response in 10 s')), 10_000)
})
const ping = await agent.didcomm.connections.sendPing(connectionRecord.id, { responseRequested: true, withReturnRouting: true })
console.log('ping sent', ping.id)
const response = await pong
console.log('ping response', response.payload.message.type, 'thid', response.payload.message.threadId)
await agent.shutdown()
