import { useMemo, useState } from 'react'
import { formatDuration } from '../timeline.js'

const CATEGORY_META = {
  lockout: { label: 'Lockout', cls: 'sev-critical' },
  sealed: { label: 'Sealed', cls: 'sev-critical' },
  overload: { label: 'WAL Overload', cls: 'sev-critical' },
  permission_denied: { label: '403 / Denied', cls: 'sev-warning' },
  quota: { label: 'Quota / 429', cls: 'sev-warning' },
  auth_failure: { label: 'Auth fail', cls: 'sev-warning' },
  other: { label: 'Error', cls: 'sev-info' },
}

function CopyCmd({ command }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    navigator.clipboard?.writeText(command).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1400)
    })
  }
  return (
    <div className="bundle-cmd">
      <code>{command}</code>
      <button type="button" className="copy-btn" onClick={copy}>
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
  )
}

function AuditTriage({ audit, onSelectPlaybook, availableCardIds }) {
  const [query, setQuery] = useState('')
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [showAllGroups, setShowAllGroups] = useState(false)

  const categories = useMemo(
    () => (audit ? Object.keys(audit.categoryCounts || {}) : []),
    [audit],
  )

  const effectiveCat =
    categoryFilter === 'all' || categories.includes(categoryFilter) ? categoryFilter : 'all'

  const filteredGroups = useMemo(() => {
    if (!audit) return []
    const q = query.trim().toLowerCase()
    return audit.errorGroups.filter((g) => {
      if (effectiveCat !== 'all' && g.category !== effectiveCat) return false
      if (!q) return true
      return (
        g.path.toLowerCase().includes(q) ||
        g.error.toLowerCase().includes(q) ||
        (g.allIps || g.topIps.map((ip) => ip.key)).some((ip) => ip.toLowerCase().includes(q)) ||
        (g.allPrincipals || g.topPrincipals.map((p) => p.key)).some((p) => p.toLowerCase().includes(q)) ||
        (g.allNamespaces || g.namespaces.map((n) => n.key)).some((n) => n.toLowerCase().includes(q))
      )
    })
  }, [audit, query, effectiveCat])

  if (!audit) return null

  const visibleGroups = showAllGroups ? filteredGroups : filteredGroups.slice(0, 12)
  const hasNonRootNamespace = audit.topNamespaces.some((n) => n.key !== 'root')
  const errorRate = audit.totalRequests > 0
    ? Math.round((audit.errorCount / audit.totalRequests) * 100)
    : 0

  return (
    <section className="audit-panel" aria-label="Vault JSON audit log triage">
      <div className="bundle-header">
        <div className="bundle-title-row">
          <h2 className="panel-title">Audit log error triage</h2>
          <span className="audit-badge">Vault JSON audit</span>
        </div>
        <div className="bundle-pills">
          <span className="audit-stat-pill">
            {audit.totalRequests.toLocaleString()} request{audit.totalRequests === 1 ? '' : 's'}
          </span>
          {audit.errorCount > 0 ? (
            <span className="bundle-pill bundle-pill-critical">
              {audit.errorCount.toLocaleString()} error{audit.errorCount === 1 ? '' : 's'} ({errorRate}%)
            </span>
          ) : (
            <span className="bundle-pill bundle-pill-ok">0 errors</span>
          )}
          {audit.uniqueIps > 0 && (
            <span className="audit-stat-pill">
              {audit.uniqueIps.toLocaleString()} client IP{audit.uniqueIps === 1 ? '' : 's'}
            </span>
          )}
          {audit.durationMs > 0 && (
            <span className="audit-stat-pill">{formatDuration(audit.durationMs)}</span>
          )}
        </div>
      </div>

      {audit.errorCount === 0 ? (
        <p className="bundle-empty">
          Parsed {audit.auditLines.toLocaleString()} Vault JSON audit log line{audit.auditLines === 1 ? '' : 's'} ({audit.totalRequests.toLocaleString()} request{audit.totalRequests === 1 ? '' : 's'}) with no error entries.
        </p>
      ) : (
        <>
          {audit.alerts.length > 0 && (
            <div className="bundle-findings audit-alerts">
              {audit.alerts.map((a, idx) => (
                <div key={`${a.category}-${idx}`} className={`bundle-finding bundle-sev-${a.severity}`}>
                  <div className="bundle-finding-head">
                    <span className={`bundle-sev-tag sev-${a.severity}`}>
                      {a.severity === 'critical' ? 'Burst / Critical' : 'Alert'}
                    </span>
                    <strong className="bundle-finding-title">{a.title}</strong>
                    {a.playbookId && availableCardIds?.has(a.playbookId) && onSelectPlaybook && (
                      <button
                        type="button"
                        className="audit-jump-btn"
                        onClick={() => onSelectPlaybook(a.playbookId)}
                      >
                        View playbook →
                      </button>
                    )}
                  </div>
                  <p className="bundle-finding-detail">{a.detail}</p>
                  {a.command && <CopyCmd command={a.command} />}
                </div>
              ))}
            </div>
          )}

          <div className="audit-hotspots">
            <div className="audit-hotspot-box">
              <div className="freq-header">Top failing client IPs</div>
              {audit.topIps.slice(0, 5).map((item) => (
                <button
                  key={item.key}
                  type="button"
                  className="audit-hotspot-row"
                  onClick={() => setQuery((cur) => (cur === item.key ? '' : item.key))}
                  title="Click to filter grouped errors by this IP"
                >
                  <code>{item.key}</code>
                  <span className="freq-count">×{item.count.toLocaleString()}</span>
                </button>
              ))}
            </div>
            <div className="audit-hotspot-box">
              <div className="freq-header">Top failing paths</div>
              {audit.topPaths.slice(0, 5).map((item) => (
                <button
                  key={item.key}
                  type="button"
                  className="audit-hotspot-row"
                  onClick={() => setQuery((cur) => (cur === item.key ? '' : item.key))}
                  title="Click to filter grouped errors by this path"
                >
                  <code>{item.key}</code>
                  <span className="freq-count">×{item.count.toLocaleString()}</span>
                </button>
              ))}
            </div>
            <div className="audit-hotspot-box">
              <div className="freq-header">Top auth principals</div>
              {audit.topPrincipals.slice(0, 5).map((item) => (
                <button
                  key={item.key}
                  type="button"
                  className="audit-hotspot-row"
                  onClick={() => setQuery((cur) => (cur === item.key ? '' : item.key))}
                  title="Click to filter grouped errors by this principal"
                >
                  <code>{item.key}</code>
                  <span className="freq-count">×{item.count.toLocaleString()}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="audit-groups-bar">
            <span className="freq-header" style={{ marginBottom: 0 }}>
              Error groups ({filteredGroups.length}{filteredGroups.length !== audit.errorGroups.length ? ` of ${audit.errorGroups.length}` : ''})
            </span>
            <div className="audit-filters">
              <input
                type="search"
                className="audit-search"
                placeholder="Filter by path, error, IP, principal..."
                aria-label="Filter audit error groups"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              {categories.length > 1 && (
                <select
                  className="sample-filter"
                  aria-label="Filter by error category"
                  value={effectiveCat}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                >
                  <option value="all">All categories</option>
                  {categories.map((cat) => (
                    <option key={cat} value={cat}>
                      {CATEGORY_META[cat]?.label || cat} ({audit.categoryCounts[cat]})
                    </option>
                  ))}
                </select>
              )}
            </div>
          </div>

          <div className="audit-group-list">
            {visibleGroups.map((g) => {
              const cat = CATEGORY_META[g.category] || CATEGORY_META.other
              const canJump = Boolean(g.playbook && availableCardIds?.has(g.playbook.id) && onSelectPlaybook)
              return (
                <div key={g.key} className="audit-group-row">
                  <div className="audit-group-top">
                    <span className="audit-count-badge">×{g.count.toLocaleString()}</span>
                    <span className={`bundle-sev-tag ${cat.cls}`}>{cat.label}</span>
                    {g.operations.length > 0 && (
                      <span className="audit-op-badge">{g.operations.join('/')}</span>
                    )}
                    <code className="audit-path">{g.path}</code>
                    {hasNonRootNamespace && g.namespaces[0] && g.namespaces[0].key !== 'root' && (
                      <span className="audit-ns-badge">ns:{g.namespaces[0].key}</span>
                    )}
                    {g.peakIn5m >= 3 && (
                      <span className="audit-peak-badge">{g.peakIn5m} in 5m</span>
                    )}
                  </div>
                  <div className="audit-group-error">{g.error}</div>
                  <div className="audit-group-meta">
                    <span>
                      <strong>IP{g.uniqueIps > 1 ? `s (${g.uniqueIps})` : ''}:</strong>{' '}
                      {g.topIps.slice(0, 3).map((ip) => `${ip.key}${g.uniqueIps > 1 ? ` (×${ip.count})` : ''}`).join(', ')}
                    </span>
                    <span>
                      <strong>Principal:</strong>{' '}
                      {g.topPrincipals.slice(0, 2).map((p) => p.key).join(', ')}
                    </span>
                    {g.playbook && (
                      canJump ? (
                        <button
                          type="button"
                          className="audit-jump-btn"
                          onClick={() => onSelectPlaybook(g.playbook.id)}
                        >
                          Playbook: {g.playbook.title} →
                        </button>
                      ) : (
                        <span className="audit-playbook-tag">Playbook: {g.playbook.title}</span>
                      )
                    )}
                  </div>
                </div>
              )
            })}
            {filteredGroups.length === 0 && (
              <p className="bundle-empty">No audit error groups match the current filter.</p>
            )}
          </div>

          {filteredGroups.length > 12 && (
            <button
              type="button"
              className="bundle-files-toggle"
              style={{ marginTop: 8 }}
              onClick={() => setShowAllGroups((v) => !v)}
            >
              {showAllGroups ? 'Show top 12 groups' : `Show all ${filteredGroups.length} groups`}
            </button>
          )}
        </>
      )}
    </section>
  )
}

export default AuditTriage
