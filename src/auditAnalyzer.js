import { analyze } from './matcher.js'

const BURST_WINDOW_MS = 5 * 60 * 1000 // 5-minute window for burst rate calculation

const CATEGORY_RULES = [
  {
    key: 'lockout',
    label: 'User lockout',
    severity: 'critical',
    re: /\b(?:locked out|login attempts exceeded|user is locked)\b/i,
    command: 'vault read sys/locked-users',
  },
  {
    key: 'sealed',
    label: 'Vault sealed / unavailable',
    severity: 'critical',
    re: /\b(?:vault is sealed|core is sealed|standby|cluster is in standby|read-only)\b/i,
    command: 'vault status',
  },
  {
    key: 'quota',
    label: 'Rate limit / quota',
    severity: 'warning',
    re: /\b(?:rate limit|quota exceeded|too many requests|lease count quota)\b/i,
    command: 'vault list sys/quotas/rate-limit',
  },
  {
    key: 'overload',
    label: 'WAL / write overload',
    severity: 'critical',
    re: /\b(?:overloaded|write controller|wal.*overload)\b/i,
    command: 'vault read -format=raw sys/metrics format=prometheus',
  },
  {
    key: 'permission_denied',
    label: '403 / Permission denied',
    severity: 'warning',
    re: /\b(?:permission denied|missing client token|invalid token|bad token|token.*expired|sentinel.*denied|control group|not authorized|unauthorized)\b/i,
    command: 'vault token capabilities <path>',
  },
  {
    key: 'auth_failure',
    label: 'Auth / login failure',
    severity: 'warning',
    re: /\b(?:invalid username or password|invalid role|invalid secret id|invalid credentials|login failed|authentication failed|jwt.*invalid|service account.*invalid|ldap.*invalid|oidc.*failed|mfa.*failed)\b/i,
    command: 'vault auth list -detailed',
  },
]

function extractJsonObject(line) {
  const trimmed = line.trim()
  if (!trimmed) return null
  // Fast pre-filter before JSON.parse for large audit logs
  if (!trimmed.includes('"type"') || !trimmed.includes('"request"')) return null
  const start = trimmed[0] === '{' ? 0 : trimmed.indexOf('{')
  if (start === -1) return null
  try {
    const obj = JSON.parse(start === 0 ? trimmed : trimmed.slice(start))
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : null
  } catch {
    return null
  }
}

export function isVaultAuditEntry(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false
  if (obj.type !== 'request' && obj.type !== 'response') return false
  if (!obj.request || typeof obj.request !== 'object' || Array.isArray(obj.request)) return false
  return typeof obj.request.path === 'string' || typeof obj.request.operation === 'string'
}

function normalizeAuditError(raw) {
  let s = String(raw || '').trim()
  if (!s) return ''
  // Strip HashiCorp go-multierror wrapper: "1 error occurred:\n\t* permission denied\n\n"
  const multi = s.match(/^\d+\s+errors?\s+occurred:\s*\n?\s*\*\s*(.+)$/is)
  if (multi) {
    s = multi[1].split(/\r?\n/)[0].trim()
  }
  return s.replace(/\s+/g, ' ').trim()
}

function extractErrorString(entry) {
  if (typeof entry.error === 'string' && entry.error.trim()) {
    return entry.error.trim()
  }
  const respErr = entry.response?.data?.error
  if (typeof respErr === 'string' && respErr.trim() && !respErr.startsWith('hmac-sha256:')) {
    return respErr.trim()
  }
  const respErrs = entry.response?.data?.errors
  if (Array.isArray(respErrs) && respErrs.length > 0) {
    const readable = respErrs.find((e) => typeof e === 'string' && e.trim() && !e.startsWith('hmac-sha256:'))
    if (readable) return readable.trim()
  }
  return ''
}

function parseTimestampMs(raw) {
  if (!raw || typeof raw !== 'string') return null
  const ms = Date.parse(raw)
  return Number.isFinite(ms) ? ms : null
}

function classifyError(errorMsg, path, mountClass) {
  for (const rule of CATEGORY_RULES) {
    if (rule.re.test(errorMsg)) return rule.key
  }
  if (mountClass === 'auth' || /^auth\//i.test(path)) {
    return 'auth_failure'
  }
  return 'other'
}

function extractPrincipal(entry) {
  const auth = entry.auth && typeof entry.auth === 'object' ? entry.auth : null
  if (!auth) return 'unauthenticated'
  if (typeof auth.display_name === 'string' && auth.display_name.trim()) {
    return auth.display_name.trim()
  }
  if (typeof auth.entity_id === 'string' && auth.entity_id.trim()) {
    return `entity:${auth.entity_id.trim()}`
  }
  if (typeof auth.token_type === 'string' && auth.token_type.trim()) {
    return `token (${auth.token_type.trim()})`
  }
  return 'unauthenticated'
}

function extractNamespace(entry) {
  const ns = entry.request?.namespace
  if (!ns || typeof ns !== 'object') return 'root'
  const p = typeof ns.path === 'string' ? ns.path.trim() : ''
  return p || 'root'
}

function topEntries(map, limit = 8) {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
    .slice(0, limit)
    .map(([key, count]) => ({ key, count }))
}

function shellQuoteArg(value) {
  const clean = String(value ?? '').replace(/[\r\n\0]/g, '')
  if (!clean) return "''"
  if (/^[A-Za-z0-9._/@:+-]+$/.test(clean) && !clean.startsWith('-')) return clean
  return `'${clean.replace(/'/g, "'\\''")}'`
}

function countMaxInWindow(timestamps, windowMs = BURST_WINDOW_MS) {
  if (!timestamps || timestamps.length === 0) return 0
  const sorted = [...timestamps].sort((a, b) => a - b)
  let maxCount = 1
  let left = 0
  for (let right = 0; right < sorted.length; right++) {
    while (sorted[right] - sorted[left] > windowMs) left++
    const span = right - left + 1
    if (span > maxCount) maxCount = span
  }
  return maxCount
}

function matchRankBucket(r) {
  if (!r?.entry?.tier && (r?.regexHits || 0) > 0) return 2
  if (r?.entry?.tier === 2) return 1
  return 0
}

export function mergeMatchResults(listA = [], listB = []) {
  const byId = new Map()
  for (const r of [...listA, ...listB]) {
    if (!r?.entry?.id) continue
    const existing = byId.get(r.entry.id)
    if (!existing) {
      byId.set(r.entry.id, { ...r, matchedLines: [...(r.matchedLines || [])] })
    } else {
      const mergedLines = [...new Set([...existing.matchedLines, ...(r.matchedLines || [])])].slice(0, 6)
      const better =
        matchRankBucket(r) > matchRankBucket(existing) ||
        (matchRankBucket(r) === matchRankBucket(existing) &&
          (r.score ?? r.confidence ?? 0) > (existing.score ?? existing.confidence ?? 0))
      if (better) {
        byId.set(r.entry.id, { ...r, matchedLines: mergedLines })
      } else {
        existing.matchedLines = mergedLines
      }
    }
  }
  return [...byId.values()].sort(
    (a, b) =>
      matchRankBucket(b) - matchRankBucket(a) ||
      (b.score ?? b.confidence ?? 0) - (a.score ?? a.confidence ?? 0) ||
      (b.regexHits ?? 0) - (a.regexHits ?? 0) ||
      (b.confidence ?? 0) - (a.confidence ?? 0),
  )
}

function matchAuditErrorGroups(errorGroups, { vaultVersion = null } = {}) {
  const seenKeys = new Set()
  const perGroupHits = []
  for (const g of errorGroups.slice(0, 20)) {
    const key = `${g.path}\0${g.error}`
    if (seenKeys.has(key)) continue
    seenKeys.add(key)
    const singleLine = `[ERROR] core: ${g.error}: request_path=${g.path}`
    const hits = analyze(singleLine, { limit: 2, vaultVersion })
    if (hits.length > 0) perGroupHits.push(...hits)
  }
  return mergeMatchResults(perGroupHits)
}

/**
 * Analyze raw text to detect and triage Vault JSON audit logs.
 * Returns null if the input does not contain Vault JSON audit log entries.
 */
export function analyzeAuditLog(rawText, { vaultVersion = null } = {}) {
  if (!rawText || typeof rawText !== 'string') return null

  const lines = rawText.split(/\r?\n/)
  let auditLines = 0
  let requestEntries = 0
  let responseEntries = 0
  let firstMs = null
  let lastMs = null

  // Correlate request/response pairs by request.id so a single failed request isn't double-counted
  const eventsById = new Map()
  const standaloneErrors = []
  const nonAuditLines = []
  const nonAuditLineNumbers = []

  for (let i = 0; i < lines.length; i++) {
    const obj = extractJsonObject(lines[i])
    if (!isVaultAuditEntry(obj)) {
      if (lines[i].trim()) {
        nonAuditLines.push(lines[i])
        nonAuditLineNumbers.push(i + 1)
      }
      continue
    }

    auditLines++
    if (obj.type === 'request') requestEntries++
    else responseEntries++

    const tsMs = parseTimestampMs(obj.time)
    if (tsMs !== null) {
      if (firstMs === null || tsMs < firstMs) firstMs = tsMs
      if (lastMs === null || tsMs > lastMs) lastMs = tsMs
    }

    const rawError = extractErrorString(obj)
    const req = obj.request || {}
    const reqId = typeof req.id === 'string' && req.id.trim() ? req.id.trim() : null
    const path = typeof req.path === 'string' && req.path.trim() ? req.path.trim() : '(unknown path)'
    const operation = typeof req.operation === 'string' ? req.operation.trim() : ''
    const remoteAddress = typeof req.remote_address === 'string' && req.remote_address.trim()
      ? req.remote_address.trim()
      : '(unknown IP)'
    const mountType = req.mount_type || obj.response?.mount_type || ''
    const mountClass = req.mount_class || obj.response?.mount_class || ''
    const principal = extractPrincipal(obj)
    const namespace = extractNamespace(obj)

    if (reqId) {
      const existing = eventsById.get(reqId)
      if (!existing) {
        eventsById.set(reqId, {
          id: reqId,
          line: i + 1,
          tsMs,
          path,
          operation,
          remoteAddress,
          mountType,
          mountClass,
          principal,
          namespace,
          rawError,
          hasError: Boolean(rawError),
        })
      } else {
        // Prefer response's error and fill any missing metadata from the paired record
        if (rawError && (obj.type === 'response' || !existing.rawError)) {
          existing.rawError = rawError
          existing.hasError = true
        }
        if (existing.path === '(unknown path)' && path !== '(unknown path)') existing.path = path
        if (!existing.operation && operation) existing.operation = operation
        if (existing.remoteAddress === '(unknown IP)' && remoteAddress !== '(unknown IP)') {
          existing.remoteAddress = remoteAddress
        }
        if (existing.principal === 'unauthenticated' && principal !== 'unauthenticated') {
          existing.principal = principal
        }
        if (existing.namespace === 'root' && namespace !== 'root') existing.namespace = namespace
        if (!existing.mountType && mountType) existing.mountType = mountType
        if (!existing.mountClass && mountClass) existing.mountClass = mountClass
        if (tsMs !== null && (existing.tsMs === null || tsMs < existing.tsMs)) existing.tsMs = tsMs
      }
    } else if (rawError) {
      standaloneErrors.push({
        id: null,
        line: i + 1,
        tsMs,
        path,
        operation,
        remoteAddress,
        mountType,
        mountClass,
        principal,
        namespace,
        rawError,
        hasError: true,
      })
    }
  }

  if (auditLines === 0) return null

  const errorEvents = [
    ...[...eventsById.values()].filter((e) => e.hasError),
    ...standaloneErrors,
  ]
  const totalRequests = Math.max(eventsById.size, requestEntries, responseEntries)

  // Group errors by (path + normalized error) and track breakdowns
  const groupMap = new Map()
  const byIp = new Map()
  const byPath = new Map()
  const byPrincipal = new Map()
  const byNamespace = new Map()
  const byCategory = new Map()
  const categoryTimestamps = new Map()

  for (const ev of errorEvents) {
    const normError = normalizeAuditError(ev.rawError) || ev.rawError
    const category = classifyError(normError, ev.path, ev.mountClass)
    const groupKey = `${ev.path}\0${normError}`

    byIp.set(ev.remoteAddress, (byIp.get(ev.remoteAddress) || 0) + 1)
    byPath.set(ev.path, (byPath.get(ev.path) || 0) + 1)
    byPrincipal.set(ev.principal, (byPrincipal.get(ev.principal) || 0) + 1)
    byNamespace.set(ev.namespace, (byNamespace.get(ev.namespace) || 0) + 1)
    byCategory.set(category, (byCategory.get(category) || 0) + 1)
    if (ev.tsMs !== null) {
      if (!categoryTimestamps.has(category)) categoryTimestamps.set(category, [])
      categoryTimestamps.get(category).push(ev.tsMs)
    }

    let grp = groupMap.get(groupKey)
    if (!grp) {
      grp = {
        key: groupKey,
        path: ev.path,
        error: normError,
        rawError: ev.rawError,
        category,
        count: 0,
        operations: new Set(),
        ips: new Map(),
        principals: new Map(),
        namespaces: new Map(),
        mountTypes: new Set(),
        firstMs: ev.tsMs,
        lastMs: ev.tsMs,
        firstLine: ev.line,
        timestamps: [],
      }
      groupMap.set(groupKey, grp)
    }
    grp.count++
    if (ev.operation) grp.operations.add(ev.operation)
    if (ev.mountType) grp.mountTypes.add(ev.mountType)
    grp.ips.set(ev.remoteAddress, (grp.ips.get(ev.remoteAddress) || 0) + 1)
    grp.principals.set(ev.principal, (grp.principals.get(ev.principal) || 0) + 1)
    grp.namespaces.set(ev.namespace, (grp.namespaces.get(ev.namespace) || 0) + 1)
    if (ev.tsMs !== null) {
      grp.timestamps.push(ev.tsMs)
      if (grp.firstMs === null || ev.tsMs < grp.firstMs) grp.firstMs = ev.tsMs
      if (grp.lastMs === null || ev.tsMs > grp.lastMs) grp.lastMs = ev.tsMs
    }
  }

  // Sort error groups by count desc, then firstMs asc
  const rawGroups = [...groupMap.values()].sort(
    (a, b) => b.count - a.count || (a.firstMs ?? Infinity) - (b.firstMs ?? Infinity) || a.path.localeCompare(b.path),
  )

  // Match top 20 unique (path, error) groups to Vault Ponytail playbooks
  const playbookCache = new Map()
  const matchPlaybook = (grp) => {
    const cacheKey = `${grp.path}\0${grp.error}`
    if (playbookCache.has(cacheKey)) return playbookCache.get(cacheKey)
    if (playbookCache.size >= 20) return null
    const synthetic = `[ERROR] core: ${grp.error} request_path=${grp.path}`
    const hits = analyze(synthetic, { limit: 1, vaultVersion })
    const hit = hits[0]
      ? {
          id: hits[0].entry.id,
          title: hits[0].entry.title,
          subsystem: hits[0].entry.subsystem,
          location: hits[0].entry.location,
          tier: hits[0].entry.tier || 1,
        }
      : null
    playbookCache.set(cacheKey, hit)
    return hit
  }

  const errorGroups = rawGroups.map((g) => ({
    key: g.key,
    path: g.path,
    error: g.error,
    category: g.category,
    count: g.count,
    operations: [...g.operations],
    mountTypes: [...g.mountTypes],
    topIps: topEntries(g.ips, 5),
    allIps: [...g.ips.keys()],
    uniqueIps: g.ips.size,
    topPrincipals: topEntries(g.principals, 5),
    allPrincipals: [...g.principals.keys()],
    namespaces: topEntries(g.namespaces, 5),
    allNamespaces: [...g.namespaces.keys()],
    firstMs: g.firstMs,
    lastMs: g.lastMs,
    firstLine: g.firstLine,
    peakIn5m: countMaxInWindow(g.timestamps),
    playbook: matchPlaybook(g),
  }))

  // Build actionable burst / anomaly alerts
  const alerts = []
  const topIpsList = topEntries(byIp, 8)
  const topPathsList = topEntries(byPath, 8)
  const topPrincipalsList = topEntries(byPrincipal, 8)
  const topNamespacesList = topEntries(byNamespace, 8)

  const lockoutCount = byCategory.get('lockout') || 0
  if (lockoutCount > 0) {
    const lockoutGroups = errorGroups.filter((g) => g.category === 'lockout')
    const topLockout = lockoutGroups[0]
    const peak = countMaxInWindow(categoryTimestamps.get('lockout'))
    alerts.push({
      severity: 'critical',
      category: 'lockout',
      title: `User lockout ${peak >= 3 ? 'burst' : 'detected'} (${lockoutCount} event${lockoutCount === 1 ? '' : 's'})`,
      detail: `Failed logins triggered Vault user lockout on ${topLockout.path}${topLockout.topIps[0] ? ` (top client ${topLockout.topIps[0].key})` : ''}${peak >= 3 ? `, peaking at ${peak} within 5m` : ''}.`,
      command: 'vault read sys/locked-users',
      playbookId: topLockout.playbook?.id || 'auth-user-locked-out',
    })
  }

  const sealedCount = byCategory.get('sealed') || 0
  if (sealedCount > 0) {
    const topSealed = errorGroups.find((g) => g.category === 'sealed')
    alerts.push({
      severity: 'critical',
      category: 'sealed',
      title: `Vault sealed / unavailable errors (${sealedCount} event${sealedCount === 1 ? '' : 's'})`,
      detail: `Clients received "${topSealed.error}" on ${topSealed.path}. Check seal status and active node health.`,
      command: 'vault status',
      playbookId: topSealed.playbook?.id || null,
    })
  }

  const permCount = byCategory.get('permission_denied') || 0
  const permPeak = countMaxInWindow(categoryTimestamps.get('permission_denied'))
  if (permCount >= 3 || (permCount > 0 && permCount === errorEvents.length)) {
    const permGroups = errorGroups.filter((g) => g.category === 'permission_denied')
    const topPerm = permGroups[0]
    alerts.push({
      severity: permPeak >= 5 ? 'critical' : 'warning',
      category: 'permission_denied',
      title: `403 / Permission denied ${permPeak >= 3 ? 'burst' : 'errors'} (${permCount} event${permCount === 1 ? '' : 's'})`,
      detail: `Top denied path: ${topPerm.path} (×${topPerm.count}, principal: ${topPerm.topPrincipals[0]?.key || 'unauthenticated'}, top client: ${topPerm.topIps[0]?.key || 'unknown'})${permPeak >= 3 ? ` — ${permPeak} within 5m` : ''}.`,
      command: `vault token capabilities -- ${shellQuoteArg(topPerm.path)}`,
      playbookId: topPerm.playbook?.id || 'token-permission-denied',
    })
  }

  const overloadCount = byCategory.get('overload') || 0
  if (overloadCount > 0) {
    const topOverload = errorGroups.find((g) => g.category === 'overload')
    const peak = countMaxInWindow(categoryTimestamps.get('overload'))
    alerts.push({
      severity: 'critical',
      category: 'overload',
      title: `WAL / write controller overload (${overloadCount} event${overloadCount === 1 ? '' : 's'})`,
      detail: `Write queue saturation ("${topOverload.error}") on ${topOverload.path}${topOverload.topIps[0] ? ` (top client ${topOverload.topIps[0].key})` : ''}${peak >= 3 ? ` — ${peak} within 5m` : ''}. Check Vault Enterprise WAL/storage write latency.`,
      command: 'vault read -format=raw sys/metrics format=prometheus',
      playbookId: topOverload.playbook?.id || 'wal-overloaded',
    })
  }

  const quotaCount = byCategory.get('quota') || 0
  if (quotaCount > 0) {
    const topQuota = errorGroups.find((g) => g.category === 'quota')
    const peak = countMaxInWindow(categoryTimestamps.get('quota'))
    alerts.push({
      severity: peak >= 5 ? 'critical' : 'warning',
      category: 'quota',
      title: `Rate-limit / quota throttling (${quotaCount} event${quotaCount === 1 ? '' : 's'})`,
      detail: `Requests hit quota limits on ${topQuota.path}${topQuota.topIps[0] ? ` (top client ${topQuota.topIps[0].key})` : ''}${peak >= 3 ? ` — ${peak} within 5m` : ''}.`,
      command: 'vault list sys/quotas/rate-limit',
      playbookId: topQuota.playbook?.id || 'token-quota-exceeded',
    })
  }

  const authFailCount = byCategory.get('auth_failure') || 0
  const authPeak = countMaxInWindow(categoryTimestamps.get('auth_failure'))
  if (authFailCount >= 3) {
    const topAuth = errorGroups.find((g) => g.category === 'auth_failure')
    alerts.push({
      severity: authPeak >= 10 ? 'critical' : 'warning',
      category: 'auth_failure',
      title: `Authentication failure ${authPeak >= 3 ? 'spike' : 'errors'} (${authFailCount} event${authFailCount === 1 ? '' : 's'})`,
      detail: `Repeated auth failures on ${topAuth.path} ("${topAuth.error}"), top client ${topAuth.topIps[0]?.key || 'unknown'}${authPeak >= 3 ? ` — ${authPeak} within 5m` : ''}.`,
      command: 'vault auth list -detailed',
      playbookId: topAuth.playbook?.id || null,
    })
  }

  // Single-client hotspot alert
  if (topIpsList.length > 0 && errorEvents.length >= 5) {
    const topIp = topIpsList[0]
    const share = Math.round((topIp.count / errorEvents.length) * 100)
    if (topIp.key !== '(unknown IP)' && share >= 60) {
      alerts.push({
        severity: 'warning',
        category: 'hotspot',
        title: `Single client IP accounts for ${share}% of all errors`,
        detail: `${topIp.key} generated ${topIp.count.toLocaleString()} of ${errorEvents.length.toLocaleString()} audit errors. Verify whether a misconfigured workload, expired token, or retry loop is running on that host.`,
        command: null,
        playbookId: null,
      })
    }
  }

  // Match each unique audit error group independently so unrelated errors cannot combine across sliding windows
  const matchedResults = matchAuditErrorGroups(errorGroups, { vaultVersion })

  return {
    auditLines,
    totalRequests,
    errorCount: errorEvents.length,
    uniqueErrorGroups: errorGroups.length,
    uniqueIps: byIp.size,
    uniquePaths: byPath.size,
    firstMs,
    lastMs,
    durationMs: firstMs !== null && lastMs !== null ? Math.max(0, lastMs - firstMs) : 0,
    alerts,
    errorGroups,
    topIps: topIpsList,
    topPaths: topPathsList,
    topPrincipals: topPrincipalsList,
    topNamespaces: topNamespacesList,
    categoryCounts: Object.fromEntries(byCategory.entries()),
    matchedResults,
    nonAuditText: nonAuditLines.join('\n'),
    nonAuditLineNumbers,
  }
}

export function buildSampleAuditLog() {
  const entries = [
    {
      time: '2026-12-06T14:00:01.102Z',
      type: 'response',
      auth: { display_name: 'kubernetes-payments-api', entity_id: 'ent-84a1', policies: ['default', 'payments-read'], token_type: 'service' },
      request: { id: 'req-101', operation: 'read', path: 'secret/data/prod/payments/db', namespace: { id: 'ns-prod', path: 'prod/' }, remote_address: '10.24.8.42', mount_type: 'kv', mount_class: 'secret' },
      response: { mount_type: 'kv' },
      error: '1 error occurred:\n\t* permission denied\n\n',
    },
    {
      time: '2026-12-06T14:00:04.215Z',
      type: 'response',
      auth: { display_name: 'kubernetes-payments-api', entity_id: 'ent-84a1', policies: ['default', 'payments-read'], token_type: 'service' },
      request: { id: 'req-102', operation: 'read', path: 'secret/data/prod/payments/db', namespace: { id: 'ns-prod', path: 'prod/' }, remote_address: '10.24.8.42', mount_type: 'kv', mount_class: 'secret' },
      response: { mount_type: 'kv' },
      error: 'permission denied',
    },
    {
      time: '2026-12-06T14:00:07.880Z',
      type: 'response',
      auth: { display_name: 'kubernetes-payments-api', entity_id: 'ent-84a1', policies: ['default', 'payments-read'], token_type: 'service' },
      request: { id: 'req-103', operation: 'read', path: 'secret/data/prod/payments/db', namespace: { id: 'ns-prod', path: 'prod/' }, remote_address: '10.24.8.42', mount_type: 'kv', mount_class: 'secret' },
      response: { mount_type: 'kv' },
      error: 'permission denied',
    },
    {
      time: '2026-12-06T14:00:11.004Z',
      type: 'response',
      auth: { display_name: 'kubernetes-payments-api', entity_id: 'ent-84a1', policies: ['default', 'payments-read'], token_type: 'service' },
      request: { id: 'req-104', operation: 'read', path: 'secret/data/prod/payments/db', namespace: { id: 'ns-prod', path: 'prod/' }, remote_address: '10.24.8.42', mount_type: 'kv', mount_class: 'secret' },
      response: { mount_type: 'kv' },
      error: 'permission denied',
    },
    {
      time: '2026-12-06T14:00:15.490Z',
      type: 'response',
      auth: { display_name: 'kubernetes-payments-api', entity_id: 'ent-84a1', policies: ['default', 'payments-read'], token_type: 'service' },
      request: { id: 'req-105', operation: 'read', path: 'secret/data/prod/payments/db', namespace: { id: 'ns-prod', path: 'prod/' }, remote_address: '10.24.8.42', mount_type: 'kv', mount_class: 'secret' },
      response: { mount_type: 'kv' },
      error: 'permission denied',
    },
    {
      time: '2026-12-06T14:00:22.110Z',
      type: 'response',
      request: { id: 'req-106', operation: 'update', path: 'auth/userpass/login/ci-deployer', namespace: { id: 'root', path: '' }, remote_address: '10.24.8.42', mount_type: 'userpass', mount_class: 'auth' },
      error: 'invalid username or password',
    },
    {
      time: '2026-12-06T14:00:25.302Z',
      type: 'response',
      request: { id: 'req-107', operation: 'update', path: 'auth/userpass/login/ci-deployer', namespace: { id: 'root', path: '' }, remote_address: '10.24.8.42', mount_type: 'userpass', mount_class: 'auth' },
      error: 'login attempts exceeded, user is locked out',
    },
    {
      time: '2026-12-06T14:00:29.740Z',
      type: 'response',
      request: { id: 'req-108', operation: 'update', path: 'auth/userpass/login/ci-deployer', namespace: { id: 'root', path: '' }, remote_address: '10.24.8.42', mount_type: 'userpass', mount_class: 'auth' },
      error: 'login attempts exceeded, user is locked out',
    },
    {
      time: '2026-12-06T14:00:35.912Z',
      type: 'response',
      request: { id: 'req-109', operation: 'update', path: 'auth/approle/login', namespace: { id: 'ns-prod', path: 'prod/' }, remote_address: '10.24.9.18', mount_type: 'approle', mount_class: 'auth' },
      error: 'rate limit quota exceeded',
    },
    {
      time: '2026-12-06T14:00:40.000Z',
      type: 'response',
      auth: { display_name: 'kubernetes-worker', entity_id: 'ent-22b0', policies: ['default', 'worker-read'], token_type: 'service' },
      request: { id: 'req-110', operation: 'read', path: 'secret/data/prod/worker/config', namespace: { id: 'ns-prod', path: 'prod/' }, remote_address: '10.24.9.18', mount_type: 'kv', mount_class: 'secret' },
      response: { mount_type: 'kv' },
    },
  ]
  return entries.map((e) => JSON.stringify(e)).join('\n')
}
