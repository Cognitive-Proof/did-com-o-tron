// A Credo module for CAWG Sign-off 1.0, wallet side: `direct`, `delegate`
// (as the principal) and `delegated` (as a remote agent).
//
//   modules: { cawgSignoff: new CawgSignoffModule({ key, chain, root, approve }) }
//   const service = agent.dependencyManager.resolve(CawgSignoffService)
import type { AgentContext, DependencyManager, Module } from '@credo-ts/core'
import {
  DidCommEventTypes,
  DidCommFeatureRegistry,
  type DidCommMessage,
  type DidCommMessageHandler,
  DidCommMessageHandlerRegistry,
  type DidCommMessageProcessedEvent,
  type DidCommMessageSentEvent,
  DidCommProtocol,
} from '@credo-ts/didcomm'

import { type CawgSignoffConfig, CawgSignoffService } from './CawgSignoffService.js'
import {
  CawgAckMessage,
  CawgNoticeMessage,
  CawgRequestMessage,
  CawgRevokeMessage,
  CawgSignRequestMessage,
  PIURI,
  PROBLEM_REPORT,
} from './messages.js'

export class CawgSignoffModule implements Module {
  readonly service: CawgSignoffService

  constructor(config: CawgSignoffConfig) {
    this.service = new CawgSignoffService(config)
  }

  register(dependencyManager: DependencyManager) {
    dependencyManager.registerInstance(CawgSignoffService, this.service)
  }

  async initialize(agentContext: AgentContext) {
    const service = this.service
    const handlers: DidCommMessageHandler[] = [
      { supportedMessages: [CawgRequestMessage], handle: (ctx) => service.processRequest(ctx as never) },
      { supportedMessages: [CawgSignRequestMessage], handle: (ctx) => service.processSignRequest(ctx as never) },
      { supportedMessages: [CawgAckMessage], handle: async (ctx) => (await service.processAck(ctx as never)) || undefined },
      { supportedMessages: [CawgNoticeMessage], handle: async (ctx) => void (await service.processNotice(ctx as never)) },
      { supportedMessages: [CawgRevokeMessage], handle: async (ctx) => void (await service.processRevoke(ctx as never)) },
    ]
    agentContext.dependencyManager.resolve(DidCommMessageHandlerRegistry).registerMessageHandlers(handlers)
    agentContext.dependencyManager.resolve(DidCommFeatureRegistry).register(new DidCommProtocol({ id: PIURI, roles: ['wallet', 'principal', 'agent'] }))  }
}

type AgentEvents = { events: { on: <T extends DidCommMessageProcessedEvent | DidCommMessageSentEvent>(type: T['type'], listener: (e: T) => void) => void } }

/** Wires the service to the agent's events (call after `agent.initialize()`):
 *  problem reports from did-com-o-tron, and our messages as Credo sends them. */
export function watchAgent(agent: AgentEvents, service: CawgSignoffService) {
  agent.events.on<DidCommMessageSentEvent>(DidCommEventTypes.DidCommMessageSent, ({ payload }) => service.sent(payload.message.message.id))
  agent.events.on<DidCommMessageProcessedEvent>(DidCommEventTypes.DidCommMessageProcessed, ({ payload }) => {
    const message = payload.message as DidCommMessage & { code?: string; comment?: string; description?: { code?: string; en?: string } }
    if (message.type !== PROBLEM_REPORT) return
    service.processProblemReport({
      code: message.code ?? message.description?.code,
      comment: message.comment ?? message.description?.en,
      threadId: message.thread?.parentThreadId ?? message.threadId,
    })
  })
}
