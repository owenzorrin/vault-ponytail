import { describe, expect, it } from 'vitest'
import { analyzeAuditLog, buildSampleAuditLog, isVaultAuditEntry } from '../src/auditAnalyzer.js'
import { analyze } from '../src/matcher.js'
import { buildTicketMarkdown } from '../src/exportMarkdown.js'

describe('analyzeAuditLog', () => {
  it('returns null for non-audit inputs including Vault server JSON logs', () => {
    expect(analyzeAuditLog('')).toBeNull()
    expect(analyzeAuditLog('2026-12-06T10:00:00Z [ERROR] core: Vault is sealed')).toBeNull()
    expect(
      analyzeAuditLog(
        JSON.stringify({ '@level': 'error', '@message': 'core: failed to unseal', '@module': 'core' }),
      ),
    ).toBeNull()
    expect(isVaultAuditEntry({ type: 'other', request: { path: 'secret/foo' } })).toBe(false)
    expect(isVaultAuditEntry({ type: 'response', request: { path: 'secret/foo' } })).toBe(true)
  })

  it('parses clean Vault audit logs with zero errors', () => {
    const log = [
      JSON.stringify({
        time: '2026-12-06T10:00:00Z',
        type: 'request',
        auth: { display_name: 'approle-app' },
        request: { id: 'req-1', operation: 'read', path: 'secret/data/app', remote_address: '10.0.0.5' },
      }),
      JSON.stringify({
        time: '2026-12-06T10:00:00.012Z',
        type: 'response',
        auth: { display_name: 'approle-app' },
        request: { id: 'req-1', operation: 'read', path: 'secret/data/app', remote_address: '10.0.0.5' },
        response: { mount_type: 'kv' },
      }),
    ].join('\n')

    const report = analyzeAuditLog(log)
    expect(report).not.toBeNull()
    expect(report.auditLines).toBe(2)
    expect(report.totalRequests).toBe(1)
    expect(report.errorCount).toBe(0)
    expect(report.errorGroups).toHaveLength(0)

    const { markdown } = buildTicketMarkdown({ rawInput: log, results: [], audit: report })
    expect(markdown).toContain('### Vault JSON Audit Log Error Triage')
    expect(markdown).toContain('with 0 errors')
    expect(markdown).not.toContain('No exact error pattern matched')
  })

  it('deduplicates paired request/response entries by request.id and merges metadata', () => {
    const log = [
      JSON.stringify({
        time: '2026-12-06T10:00:00Z',
        type: 'request',
        auth: { display_name: 'ldap-alice' },
        request: { id: 'req-dup', operation: 'read', path: 'secret/data/prod', remote_address: '10.1.2.3' },
        error: 'permission denied',
      }),
      JSON.stringify({
        time: '2026-12-06T10:00:00.005Z',
        type: 'response',
        request: { id: 'req-dup', operation: 'read', path: 'secret/data/prod' },
        error: '1 error occurred:\n\t* permission denied\n\n',
      }),
    ].join('\n')

    const report = analyzeAuditLog(log)
    expect(report.totalRequests).toBe(1)
    expect(report.errorCount).toBe(1)
    expect(report.errorGroups).toHaveLength(1)
    expect(report.errorGroups[0].error).toBe('permission denied')
    expect(report.errorGroups[0].topIps[0].key).toBe('10.1.2.3')
    expect(report.errorGroups[0].topPrincipals[0].key).toBe('ldap-alice')
  })

  it('handles syslog-prefixed audit lines and ignores HMAC-hashed response.data.error', () => {
    const lines = [
      'Dec  6 10:00:01 vault-1 vault-audit: ' +
        JSON.stringify({
          time: '2026-12-06T10:00:01Z',
          type: 'response',
          request: { id: 'r1', operation: 'read', path: 'secret/data/a', remote_address: '10.0.0.10' },
          response: { data: { error: 'hmac-sha256:abcdef123456' } },
        }),
      'Dec  6 10:00:02 vault-1 vault-audit: ' +
        JSON.stringify({
          time: '2026-12-06T10:00:02Z',
          type: 'response',
          request: { id: 'r2', operation: 'read', path: 'secret/data/b', remote_address: '10.0.0.10' },
          response: { data: { error: 'Vault is sealed' } },
        }),
    ].join('\n')

    const report = analyzeAuditLog(lines)
    expect(report.auditLines).toBe(2)
    expect(report.errorCount).toBe(1)
    expect(report.errorGroups[0].path).toBe('secret/data/b')
    expect(report.errorGroups[0].error).toBe('Vault is sealed')
    expect(report.alerts.some((a) => a.category === 'sealed')).toBe(true)
  })

  it('detects 403 bursts, lockouts, quota throttling, hotspot IPs, and links playbooks on sample audit log', () => {
    const sample = buildSampleAuditLog()
    const report = analyzeAuditLog(sample)
    expect(report).not.toBeNull()
    expect(report.totalRequests).toBe(10)
    expect(report.errorCount).toBe(9)
    expect(report.topIps[0]).toEqual({ key: '10.24.8.42', count: 8 })
    expect(report.topPaths[0]).toEqual({ key: 'secret/data/prod/payments/db', count: 5 })
    expect(report.topNamespaces.some((n) => n.key === 'prod/')).toBe(true)

    const alertCategories = report.alerts.map((a) => a.category)
    expect(alertCategories).toContain('permission_denied')
    expect(alertCategories).toContain('lockout')
    expect(alertCategories).toContain('quota')
    expect(alertCategories).toContain('hotspot')

    const permGroup = report.errorGroups.find((g) => g.path === 'secret/data/prod/payments/db')
    expect(permGroup.count).toBe(5)
    expect(permGroup.peakIn5m).toBe(5)
    expect(permGroup.playbook?.id).toBe('token-permission-denied')

    const lockoutGroup = report.errorGroups.find((g) => g.category === 'lockout')
    expect(lockoutGroup.playbook?.id).toBe('auth-user-locked-out')

    // matcherInput feeds cleanly into the main matcher
    const matches = analyze(report.matcherInput, { limit: 10 })
    const matchIds = matches.map((m) => m.entry.id)
    expect(matchIds).toContain('token-permission-denied')
    expect(matchIds).toContain('auth-user-locked-out')
  })

  it('redacts IPv4/IPv6 addresses and escapes Markdown injection in ticket export', () => {
    const log = [
      JSON.stringify({
        time: '2026-12-06T11:00:00Z',
        type: 'response',
        auth: { display_name: '[evil](https://evil.test)' },
        request: { id: 'r-v6-1', operation: 'read', path: 'secret/data/app', remote_address: '2001:db8::42' },
        error: 'permission denied [click](https://evil.test)',
      }),
      JSON.stringify({
        time: '2026-12-06T11:00:01Z',
        type: 'response',
        auth: { display_name: '[evil](https://evil.test)' },
        request: { id: 'r-v6-2', operation: 'read', path: 'secret/data/app', remote_address: '10.99.88.77' },
        error: 'permission denied [click](https://evil.test)',
      }),
    ].join('\n')

    const report = analyzeAuditLog(log)
    const { markdown, redaction } = buildTicketMarkdown({
      rawInput: log,
      results: [],
      audit: report,
      redact: true,
    })

    const triageSection = markdown.split('### Input log')[0]
    expect(triageSection).toContain('### Vault JSON Audit Log Error Triage')
    expect(markdown).not.toContain('2001:db8::42')
    expect(markdown).not.toContain('10.99.88.77')
    expect(triageSection).toContain('[REDACTED_IP]')
    expect(triageSection).not.toContain('[click](https://evil.test)')
    expect(triageSection).not.toContain('[evil](https://evil.test)')
    expect(triageSection).toContain('\\[click\\]\\(https://evil.test\\)')
    expect(redaction.total).toBeGreaterThan(0)
  })
})
