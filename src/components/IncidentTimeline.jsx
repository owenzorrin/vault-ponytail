import { formatDuration, formatShortTime } from '../timeline.js'
import { formatBytes } from '../fileLoader.js'

function IncidentTimeline({ timeline, uploadedFile, onSelectError }) {
  if (!timeline || timeline.totalLines === 0) return null

  const spansMultipleDays = timeline.durationMs >= 24 * 60 * 60 * 1000
  const hasSpan = Boolean(timeline.firstTimestamp && timeline.lastTimestamp)
  const maxBucketTotal = timeline.buckets.reduce((m, b) => Math.max(m, b.errors + b.warns, b.total), 1)
  const maxFreq = timeline.entries.reduce((m, e) => Math.max(m, e.count), 1)

  const firstErr = timeline.firstError

  return (
    <section className="timeline-panel" aria-label="Incident timeline and summary">
      <div className="timeline-header">
        <div>
          <h3 className="timeline-title">Incident summary &amp; timeline</h3>
          {uploadedFile && (
            <p className="timeline-file-meta">
              <strong>{uploadedFile.name}</strong> ({formatBytes(uploadedFile.size)}
              {uploadedFile.gzip ? ', gzip' : ''}
              {uploadedFile.truncated ? ', capped at first 10 MB' : ''})
            </p>
          )}
        </div>
        <div className="timeline-stats">
          <span className="stat-pill">{timeline.totalLines.toLocaleString()} lines</span>
          {timeline.errorLines > 0 && (
            <span className="stat-pill stat-error">{timeline.errorLines.toLocaleString()} ERROR</span>
          )}
          {timeline.warnLines > 0 && (
            <span className="stat-pill stat-warn">{timeline.warnLines.toLocaleString()} WARN</span>
          )}
          {hasSpan && (
            <span className="stat-pill stat-time" title={`${timeline.firstTimestamp.raw} → ${timeline.lastTimestamp.raw}`}>
              {formatShortTime(timeline.firstTimestamp, spansMultipleDays)}
              {timeline.durationMs > 0 ? ` → ${formatShortTime(timeline.lastTimestamp, spansMultipleDays)} (${formatDuration(timeline.durationMs)})` : ''}
            </span>
          )}
        </div>
      </div>

      {firstErr && (
        <div className="first-cascade">
          <span className="badge first-cascade-badge">First in cascade</span>
          <div className="first-cascade-body">
            <button
              type="button"
              className="first-cascade-link"
              onClick={() => onSelectError && onSelectError(firstErr.id)}
            >
              {firstErr.title}
            </button>
            <span className="first-cascade-meta">
              {firstErr.firstTimestamp ? formatShortTime(firstErr.firstTimestamp, spansMultipleDays) : ''}
              {firstErr.firstTimestamp && firstErr.firstLine ? ' · ' : ''}
              {firstErr.firstLine ? `line ${firstErr.firstLine}` : ''}
              {firstErr.count > 1 ? ` · ×${firstErr.count.toLocaleString()} occurrences` : ''}
            </span>
          </div>
        </div>
      )}

      {timeline.buckets.length > 0 && (timeline.errorLines > 0 || timeline.warnLines > 0) && (
        <div className="timeline-chart-wrap">
          <div className="timeline-chart-header">
            <span>
              {timeline.bucketMode === 'time' ? 'Error & warning activity over time' : 'Error & warning distribution across log'}
            </span>
            <span className="timeline-legend">
              <span className="legend-dot legend-err" /> Error
              <span className="legend-dot legend-warn" /> Warn
            </span>
          </div>
          <div className="timeline-bars" role="img" aria-label="Error and warning histogram">
            {timeline.buckets.map((b) => {
              const errWarn = b.errors + b.warns
              const errPct = Math.round((b.errors / maxBucketTotal) * 100)
              const warnPct = Math.round((b.warns / maxBucketTotal) * 100)
              const otherPct = errWarn === 0 && b.total > 0 ? Math.max(8, Math.round((b.total / maxBucketTotal) * 35)) : 0
              const label = timeline.bucketMode === 'time'
                ? `${formatShortTime({ ms: b.startMs }, spansMultipleDays)}–${formatShortTime({ ms: b.endMs }, spansMultipleDays)}: ${b.errors} error, ${b.warns} warn (${b.total} lines)`
                : `Lines ${b.startLine}–${b.endLine}: ${b.errors} error, ${b.warns} warn (${b.total} lines)`
              return (
                <div key={b.index} className="timeline-bar-slot" title={label}>
                  {b.warns > 0 && <span className="bar-seg bar-warn" style={{ height: `${Math.max(warnPct, 8)}%` }} />}
                  {b.errors > 0 && <span className="bar-seg bar-error" style={{ height: `${Math.max(errPct, 10)}%` }} />}
                  {otherPct > 0 && <span className="bar-seg bar-info" style={{ height: `${otherPct}%` }} />}
                </div>
              )
            })}
          </div>
          <div className="timeline-axis">
            <span>
              {timeline.bucketMode === 'time'
                ? formatShortTime(timeline.firstTimestamp, spansMultipleDays)
                : `Line ${(timeline.buckets[0]?.startLine ?? 1).toLocaleString()}`}
            </span>
            <span>
              {timeline.bucketMode === 'time'
                ? formatShortTime(timeline.lastTimestamp, spansMultipleDays)
                : `Line ${(timeline.buckets[timeline.buckets.length - 1]?.endLine ?? timeline.totalLines).toLocaleString()}`}
            </span>
          </div>
        </div>
      )}

      {timeline.entries.length > 1 && (
        <div className="freq-list">
          <div className="freq-header">Matched error frequency</div>
          {timeline.entries.map((item) => (
            <button
              key={item.id}
              type="button"
              className="freq-row"
              onClick={() => onSelectError && onSelectError(item.id)}
            >
              <span className={`sample-sub subsystem-${item.subsystem}`}>{item.subsystem}</span>
              <span className="freq-title">{item.title}</span>
              <span className="freq-bar-track">
                <span
                  className={`freq-bar-fill ${item.isFirstInCascade ? 'freq-bar-first' : ''}`}
                  style={{ width: `${Math.max(8, Math.round((item.count / maxFreq) * 100))}%` }}
                />
              </span>
              <span className="freq-count">×{item.count.toLocaleString()}</span>
              <span className="freq-when">
                {item.firstTimestamp
                  ? formatShortTime(item.firstTimestamp, spansMultipleDays)
                  : item.firstLine !== null
                    ? `L${item.firstLine}`
                    : '—'}
              </span>
            </button>
          ))}
        </div>
      )}
    </section>
  )
}

export default IncidentTimeline
