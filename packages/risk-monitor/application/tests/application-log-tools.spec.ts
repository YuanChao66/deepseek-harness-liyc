import { describe, expect, it } from 'vitest'
import { HarnessError } from '@deepseek-ai/dsh-error'
import type { QueryApplicationLogsOutput } from '@deepseek-ai/dsh-risk-monitor-contracts'
import { QueryApplicationLogsUseCase } from '../src/application-log-tools.ts'
import type { ApplicationLogQueryPort } from '../src/application-log-tools.ts'
import type { ToolUseCaseContext, ToolUseCasePort } from '../src/tool-service.ts'

const CONTEXT: ToolUseCaseContext = {
  requestId: 'req-1',
  toolName: 'query_application_logs',
  sessionId: 'session-1',
  input: { logSourceId: 'log-ssh-app-1' },
}

const OUTPUT: QueryApplicationLogsOutput = {
  entries: [],
  truncated: false,
  nextCursor: null,
  dataQuality: { status: 'NORMAL', completeness: 1, freshness: null, parseErrorRate: 0, missingFields: [], reasons: [], sampledAt: '2026-01-01T12:00:00.000Z' },
  scannedBytes: 0,
  matchedLines: 0,
}

function fakeService(): { service: ApplicationLogQueryPort; calls: { input: unknown; sessionId: string }[] } {
  const calls: { input: unknown; sessionId: string }[] = []
  const service: ApplicationLogQueryPort = {
    query: async (input, context) => {
      calls.push({ input, sessionId: context.sessionId })
      return OUTPUT
    },
  }
  return { service, calls }
}

const fallback: ToolUseCasePort = {
  execute: async context => ({ output: { fallback: context.toolName } }),
}

describe('QueryApplicationLogsUseCase', () => {
  it('routes query_application_logs to the read-only query service and returns logical object refs', async () => {
    const fake = fakeService()
    const useCase = new QueryApplicationLogsUseCase({ getService: () => fake.service, fallback })
    const result = await useCase.execute(CONTEXT)
    expect(fake.calls).toEqual([{ input: CONTEXT.input, sessionId: 'session-1' }])
    expect(result.output).toEqual(OUTPUT)
    expect(result.objectRefs).toEqual([{ type: 'log_source', id: 'log-ssh-app-1' }])
  })

  it('delegates other tools to the fallback use case', async () => {
    const useCase = new QueryApplicationLogsUseCase({ getService: () => fakeService().service, fallback })
    const result = await useCase.execute({ ...CONTEXT, toolName: 'query_task_status', input: {} })
    expect(result.output).toEqual({ fallback: 'query_task_status' })
  })

  it('fails with PERSISTENCE_ERROR when the query service is unavailable', async () => {
    const useCase = new QueryApplicationLogsUseCase({ getService: () => null, fallback })
    await expect(useCase.execute(CONTEXT)).rejects.toMatchObject({ code: 'PERSISTENCE_ERROR' })
    await expect(useCase.execute(CONTEXT)).rejects.toBeInstanceOf(HarnessError)
  })
})
