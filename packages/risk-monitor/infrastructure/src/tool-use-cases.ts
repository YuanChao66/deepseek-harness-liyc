import { HarnessError } from '@deepseek-ai/dsh-error'
import type { ToolUseCaseContext, ToolUseCasePort, ToolUseCaseResult } from '@deepseek-ai/dsh-risk-monitor-application'

/**
 * P1 placeholder use-case dispatcher. Business tool handlers are delivered by
 * P2/P3/P5/P6; until then every ready-state invocation fails explicitly rather
 * than pretending to execute business work.
 */
export class UnavailableToolUseCaseAdapter implements ToolUseCasePort {
  /**
   * Reject a business tool invocation until a later ticket provides use cases.
   * @param context - invocation context.
   * @returns never; throws a structured error.
   */
  execute(context: ToolUseCaseContext): Promise<ToolUseCaseResult> {
    return Promise.reject(new HarnessError(
      `Business use case for ${context.toolName} is not implemented in the P1 lifecycle baseline`,
      'INTERNAL_ERROR',
    ))
  }
}
