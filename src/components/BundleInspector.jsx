import { useState } from 'react'
import { formatBytes } from '../fileLoader.js'

const SEV_LABEL = {
  critical: 'Critical',
  warning: 'Warning',
  info: 'Info',
  ok: 'Healthy',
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

function BundleInspector({ bundle, selectedLogPath, onSelectLog }) {
  const [showFiles, setShowFiles] = useState(false)
  if (!bundle) return null

  const { summary, findings, counts, metricsStats, logEntries, files } = bundle

  const metaItems = [
    summary.vaultVersion && { label: 'Vault', value: summary.vaultVersion },
    summary.clusterName && { label: 'Cluster', value: summary.clusterName },
    summary.hostname && { label: 'Host', value: summary.hostname },
    summary.os && { label: 'OS', value: summary.os },
    summary.storageType && { label: 'Storage', value: summary.storageType },
    summary.sealed !== null && { label: 'Seal', value: summary.sealed ? 'Sealed' : 'Unsealed' },
    summary.haEnabled !== null && {
      label: 'HA Mode',
      value: !summary.haEnabled
        ? 'Standalone'
        : summary.performanceStandby
          ? 'Perf Standby'
          : summary.standby
            ? 'Standby'
            : 'Active',
    },
    summary.drMode && summary.drMode !== 'disabled' && { label: 'DR', value: summary.drMode },
    summary.perfMode && summary.perfMode !== 'disabled' && { label: 'Perf Rep', value: summary.perfMode },
    metricsStats?.maxGoroutines !== null && metricsStats?.maxGoroutines !== undefined && {
      label: 'Peak Goroutines',
      value: metricsStats.maxGoroutines.toLocaleString(),
    },
    metricsStats?.maxAllocBytes !== null && metricsStats?.maxAllocBytes !== undefined && {
      label: 'Peak Heap',
      value: formatBytes(metricsStats.maxAllocBytes),
    },
  ].filter(Boolean)

  return (
    <section className="bundle-panel" aria-label="Debug bundle inspector">
      <div className="bundle-header">
        <div className="bundle-title-row">
          <h2 className="panel-title">Bundle inspector</h2>
          <span className="bundle-type-badge">{summary.bundleType}</span>
          <span className="bundle-name">{summary.bundleName}</span>
        </div>
        <div className="bundle-pills">
          {counts.critical > 0 && (
            <span className="bundle-pill bundle-pill-critical">{counts.critical} critical</span>
          )}
          {counts.warning > 0 && (
            <span className="bundle-pill bundle-pill-warning">{counts.warning} warning{counts.warning === 1 ? '' : 's'}</span>
          )}
          {counts.ok > 0 && (
            <span className="bundle-pill bundle-pill-ok">{counts.ok} healthy</span>
          )}
          <button
            type="button"
            className="bundle-files-toggle"
            onClick={() => setShowFiles((v) => !v)}
          >
            {showFiles ? 'Hide' : 'Show'} files ({files.length})
          </button>
        </div>
      </div>

      {metaItems.length > 0 && (
        <div className="bundle-meta-grid">
          {metaItems.map((m) => (
            <div key={m.label} className="bundle-meta-item">
              <span className="bundle-meta-label">{m.label}</span>
              <span className="bundle-meta-value">{m.value}</span>
            </div>
          ))}
        </div>
      )}

      {findings.length > 0 ? (
        <div className="bundle-findings">
          {findings.map((f, idx) => (
            <div key={`${f.subsystem}-${idx}`} className={`bundle-finding bundle-sev-${f.severity}`}>
              <div className="bundle-finding-head">
                <span className={`bundle-sev-tag sev-${f.severity}`}>{SEV_LABEL[f.severity] || f.severity}</span>
                <span className={`badge subsystem-${f.subsystem}`}>{f.subsystem}</span>
                <strong className="bundle-finding-title">{f.title}</strong>
              </div>
              <p className="bundle-finding-detail">{f.detail}</p>
              {f.command && <CopyCmd command={f.command} />}
            </div>
          ))}
        </div>
      ) : (
        <p className="bundle-empty">
          Archive loaded ({files.length} file{files.length === 1 ? '' : 's'}), but no recognized Vault diagnostic JSON artifacts were found.
          {logEntries.length > 0 ? ' Bundled logs are analyzed below.' : ''}
        </p>
      )}

      {logEntries.length > 0 && (
        <div className="bundle-logs-bar">
          <span className="bundle-logs-label">
            Bundled log{logEntries.length === 1 ? '' : 's'} ({logEntries.length}):
          </span>
          {logEntries.length === 1 ? (
            <code className="bundle-log-single">{logEntries[0].path}</code>
          ) : (
            <select
              className="bundle-log-select"
              aria-label="Select bundled log file to analyze"
              value={selectedLogPath || logEntries[0].path}
              onChange={(e) => onSelectLog?.(e.target.value)}
            >
              {logEntries.map((le) => (
                <option key={le.path} value={le.path}>
                  {le.path} ({formatBytes(le.size)})
                </option>
              ))}
            </select>
          )}
        </div>
      )}

      {showFiles && (
        <div className="bundle-files-list">
          {files.map((f) => (
            <div key={f.path} className="bundle-file-row">
              <code>{f.path}</code>
              <span>{formatBytes(f.size)}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}

export default BundleInspector
