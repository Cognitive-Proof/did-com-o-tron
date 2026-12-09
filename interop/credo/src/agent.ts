// A Credo-ts agent with DIDComm v2 only, in-memory Askar storage and no
// inbound endpoint: like a phone wallet, it reaches did-com-o-tron over
// a WebSocket and gets replies and pushes on the same socket.
import 'reflect-metadata'

import { AskarModule } from '@credo-ts/askar'
import { Agent, ConsoleLogger, LogLevel } from '@credo-ts/core'
import { DidCommModule, DidCommWsOutboundTransport } from '@credo-ts/didcomm'
import { agentDependencies } from '@credo-ts/node'
import { askarNodeJS } from '@openwallet-foundation/askar-nodejs'

export function makeAgent(name: string, extraModules: Record<string, unknown> = {}) {
  const logLevel = process.env.CREDO_LOG ? (LogLevel[process.env.CREDO_LOG as keyof typeof LogLevel] ?? LogLevel.Debug) : LogLevel.Warn
  return new Agent({
    config: { logger: new ConsoleLogger(logLevel) },
    dependencies: agentDependencies,
    modules: {
      didcomm: new DidCommModule({
        didcommVersions: ['v2'],
        // WebSocket only: did-com-o-tron pushes `sign-request` mid-signing.
        transports: { outbound: [new DidCommWsOutboundTransport()] },
        connections: { autoAcceptConnections: true, autoCreateConnectionOnFirstMessage: true },
      }),
      askar: new AskarModule({
        askar: askarNodeJS,
        store: { id: `${name}-${Date.now()}`, key: name, database: { type: 'sqlite', config: { inMemory: true } } },
      }),
      ...extraModules,
    },
  })
}
