import { describe, expect, it } from 'vitest'
import { Config } from '../src/config.ts'
import { RuntimeConfigAdapter } from '@deepseek-ai/dsh-risk-monitor-infrastructure'

function validRawConfig(): Record<string, unknown> {
  return {
    enabled: true,
    dataDir: '/tmp/risk-monitor-test/data',
    sqlitePath: '/tmp/risk-monitor-test/data/risk-monitor.sqlite',
    businessConfigPath: '/tmp/risk-monitor-test/business-config.yaml',
    scheduler: { enabled: true },
    admin: {
      authMode: 'OS_ACL',
      commandDir: '/tmp/risk-monitor-test/admin/commands',
      acl: 'risk-monitor-admins',
      allowedCommands: ['CONFIG_RELOAD'],
      signingKeyRef: null,
    },
    notification: { agentTarget: { sessionId: 'session-1' } },
    logLevel: 'INFO',
    logging: { maxFileBytes: 1048576, maxFiles: 5 },
  }
}

describe('Host Config schema', () => {
  it('declares only the documented runtime fields and fills admin timing defaults', async () => {
    expect(Object.keys(Config.dict ?? {}).sort()).toEqual([
      'admin', 'businessConfigPath', 'dataDir', 'enabled', 'logLevel', 'logging', 'notification', 'scheduler', 'sqlitePath',
    ])
    expect(Object.keys(Config.dict?.admin?.dict ?? {}).sort()).toEqual([
      'acl', 'allowedCommands', 'authMode', 'clockSkewSeconds', 'commandDir', 'nonceTtlSeconds', 'signingKeyRef',
    ])
    expect(Object.keys(Config.dict?.scheduler?.dict ?? {})).toEqual(['enabled'])
    expect(Object.keys(Config.dict?.notification?.dict ?? {})).toEqual(['agentTarget'])
    for (const forbidden of ['rules', 'thresholds', 'metricFormula', 'sql', 'queries', 'schedule', 'sources', 'ruleProfiles']) {
      expect(Config.dict?.[forbidden]).toBeUndefined()
    }
    const result = await Config['~standard'].validate(validRawConfig())
    expect(result).toHaveProperty('value')
    const value = (result as { value: Record<string, unknown> }).value
    expect(Object.keys(value).sort()).toEqual([
      'admin', 'businessConfigPath', 'dataDir', 'enabled', 'logLevel', 'logging', 'notification', 'scheduler', 'sqlitePath',
    ])
    expect(value.admin).toMatchObject({ clockSkewSeconds: 300, nonceTtlSeconds: 600 })
  })

  it('rejects missing required fields and invalid field values at Loader validation', async () => {
    const validate = Config['~standard'].validate
    const missingEnabled = validRawConfig()
    delete missingEnabled.enabled
    expect(await validate(missingEnabled)).toHaveProperty('issues')
    const missingScheduler = validRawConfig()
    delete missingScheduler.scheduler
    expect(await validate(missingScheduler)).toHaveProperty('issues')
    for (const invalid of [
      { ...validRawConfig(), dataDir: '' },
      { ...validRawConfig(), logLevel: 'VERBOSE' },
      { ...validRawConfig(), scheduler: { enabled: 'yes' } },
      { ...validRawConfig(), admin: { ...(validRawConfig().admin as Record<string, unknown>), authMode: 'PASSWORD' } },
      { ...validRawConfig(), admin: { ...(validRawConfig().admin as Record<string, unknown>), allowedCommands: [] } },
      { ...validRawConfig(), admin: { ...(validRawConfig().admin as Record<string, unknown>), clockSkewSeconds: 0 } },
      { ...validRawConfig(), admin: { ...(validRawConfig().admin as Record<string, unknown>), clockSkewSeconds: 1.5 } },
      { ...validRawConfig(), admin: { ...(validRawConfig().admin as Record<string, unknown>), nonceTtlSeconds: -1 } },
      { ...validRawConfig(), notification: { agentTarget: { sessionId: '' } } },
    ]) {
      expect(await validate(invalid)).toHaveProperty('issues')
    }
  })

  it('keeps business configuration out of the Host Config and rejects it during strict runtime resolution', async () => {
    const raw = { ...validRawConfig(), rules: [{ ruleId: 'rule-1' }], thresholds: { high: 60 }, schedule: { window: '5m' } }
    const result = await Config['~standard'].validate(raw)
    expect(result).toHaveProperty('value')
    const adapter = new RuntimeConfigAdapter()
    const missingSigningKeyRef = validRawConfig()
    delete (missingSigningKeyRef.admin as Record<string, unknown>).signingKeyRef
    await expect(adapter.resolve(missingSigningKeyRef)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
    await expect(adapter.resolve(raw)).rejects.toMatchObject({ code: 'RISK_MONITOR_CONFIG_INVALID' })
    await expect(adapter.resolve(raw)).rejects.toThrow(/rules|thresholds|schedule/u)
  })
})
