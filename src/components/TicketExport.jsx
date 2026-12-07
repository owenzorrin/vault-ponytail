import { useMemo, useState } from 'react'
import { buildTicketMarkdown } from '../exportMarkdown.js'
import { formatRedactionSummary } from '../redact.js'

function TicketExport({ rawInput, results, vaultVersion, checkedById, timeline = null, fileName = null, bundle = null, audit = null }) {
  const [redact, setRedact] = useState(true)
  const [showPreview, setShowPreview] = useState(false)
  const [copied, setCopied] = useState(false)

  const { markdown, redaction } = useMemo(
    () => buildTicketMarkdown({ rawInput, results, vaultVersion, checkedById, redact, timeline, fileName, bundle, audit }),
    [rawInput, results, vaultVersion, checkedById, redact, timeline, fileName, bundle, audit],
  )

  const summary = useMemo(
    () => formatRedactionSummary(redaction.counts),
    [redaction.counts],
  )

  const copyMarkdown = async () => {
    try {
      await navigator.clipboard.writeText(markdown)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard unavailable */
    }
  }

  const downloadMarkdown = () => {
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    const date = new Date().toISOString().slice(0, 10)
    a.href = url
    a.download = `vault-ponytail-triage-${date}.md`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="export-panel">
      <div className="export-bar">
        <label className="redact-toggle" title="Scrub Vault tokens, JWTs, AWS keys/ARNs, passwords, emails, and IP addresses">
          <input type="checkbox" checked={redact} onChange={(e) => setRedact(e.target.checked)} />
          <span>Auto-redact secrets &amp; IPs</span>
        </label>
        {redact && redaction.total > 0 && (
          <span className="badge redact-badge" title={`Redacted: ${summary}`}>
            {redaction.total} redacted
          </span>
        )}
        <div className="export-actions">
          <button type="button" className="export-btn" onClick={copyMarkdown}>
            {copied ? 'Copied Markdown' : 'Copy Markdown'}
          </button>
          <button type="button" className="export-btn" onClick={downloadMarkdown}>
            Download .md
          </button>
          <button
            type="button"
            className="export-btn export-btn-ghost"
            onClick={() => setShowPreview((p) => !p)}
            aria-expanded={showPreview}
          >
            {showPreview ? 'Hide preview' : 'Preview'}
          </button>
        </div>
      </div>
      {showPreview && (
        <pre className="export-preview"><code>{markdown}</code></pre>
      )}
    </div>
  )
}

export default TicketExport
