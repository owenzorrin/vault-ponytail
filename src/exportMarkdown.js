import { rankArticles, rankArticlesForRawLog } from './articles.js'
import { GENERIC_TRIAGE, inferLogContext } from './matcher.js'
import { SUBSYSTEM_GUIDANCE } from './subsystemGuidance.js'
import { formatRedactionSummary, redactText } from './redact.js'

const LOCATION_LABEL = { internal: 'Internal (Vault)', external: 'External (infra/client)', both: 'Both (Vault & external)' }

function safeFence(text) {
  const runs = String(text ?? '').match(/`{3,}/g)
  const maxLen = runs ? Math.max(...runs.map((r) => r.length)) : 2
  return '`'.repeat(Math.max(3, maxLen + 1))
}

function formatChecklist(steps, doneFlags = []) {
  return steps.map((s, i) => {
    const mark = doneFlags[i] ? 'x' : ' '
    const cmd = s.command ? ` — \`${s.command}\`` : ''
    return `- [${mark}] ${s.step}${cmd}`
  })
}

export function buildTicketMarkdown({
  rawInput = '',
  results = [],
  vaultVersion = null,
  checkedById = {},
  redact = true,
} = {}) {
  const redactedInput = redact ? redactText(rawInput) : { text: String(rawInput ?? ''), counts: {}, total: 0 }
  const scrub = (s) => (redact ? redactText(s).text : String(s ?? ''))

  const lines = []
  lines.push('## Vault Ponytail Triage Report')
  lines.push('')
  lines.push(`- **Vault version:** ${vaultVersion ? `${vaultVersion}.x` : 'All versions'}`)
  lines.push(`- **Matches found:** ${results.length}`)
  if (redact) {
    lines.push(
      redactedInput.total > 0
        ? `- **Redaction:** Enabled (${formatRedactionSummary(redactedInput.counts)})`
        : '- **Redaction:** Enabled (no sensitive values detected)',
    )
  } else {
    lines.push('- **Redaction:** Disabled (verify no tokens/IPs remain before sharing)')
  }
  lines.push('')

  if (results.length > 0) {
    results.forEach((r, idx) => {
      const { entry, confidence, matchedLines } = r
      const badges = [
        entry.subsystem,
        LOCATION_LABEL[entry.location] || entry.location,
        ...(entry.enterprise ? ['Enterprise'] : []),
        ...(entry.tier === 2 ? ['Auto-indexed'] : []),
        `${confidence}% match`,
      ]
      lines.push(`### #${idx + 1} ${entry.title}`)
      lines.push(`*${badges.join(' · ')}*`)
      lines.push('')
      lines.push(entry.summary)
      lines.push('')

      if (matchedLines.length > 0) {
        const snippet = scrub(matchedLines[0])
        lines.push(`**Matched line:** \`${snippet.replace(/`/g, "'")}\``)
        lines.push('')
      }

      if (entry.internal_causes.length > 0) {
        lines.push('**Inside Vault causes:**')
        entry.internal_causes.forEach((c) => lines.push(`- ${c}`))
        lines.push('')
      }
      if (entry.external_causes.length > 0) {
        lines.push('**Outside Vault causes:**')
        entry.external_causes.forEach((c) => lines.push(`- ${c}`))
        lines.push('')
      }

      lines.push('**Troubleshooting checklist:**')
      lines.push(...formatChecklist(entry.troubleshooting_steps, checkedById[entry.id]))
      lines.push('')

      const articles = rankArticles(entry, matchedLines.join('\n'), { limit: 4 })
      if (articles.length > 0) {
        lines.push('**Related KB & docs:**')
        articles.forEach(({ article }) => {
          const tag = article.source === 'kb' ? 'KB' : 'Docs'
          lines.push(`- [${tag}] [${article.title}](${article.url})`)
        })
        lines.push('')
      }
    })
  } else {
    const { subsystem, httpStatus } = inferLogContext(rawInput)
    const steps = (subsystem && SUBSYSTEM_GUIDANCE[subsystem]?.troubleshooting_steps) || GENERIC_TRIAGE
    const articles = rankArticlesForRawLog(rawInput, { subsystem, limit: 5 })

    lines.push('### No exact error pattern matched')
    const meta = [
      ...(subsystem ? [`Inferred subsystem: ${subsystem}`] : []),
      ...(httpStatus ? [`HTTP ${httpStatus}`] : []),
    ]
    if (meta.length > 0) {
      lines.push(`*${meta.join(' · ')}*`)
      lines.push('')
    }
    lines.push('**Triage checklist:**')
    lines.push(...formatChecklist(steps, checkedById.__nomatch__))
    lines.push('')

    if (articles.length > 0) {
      lines.push('**Related KB & docs (from log keywords):**')
      articles.forEach(({ article }) => {
        const tag = article.source === 'kb' ? 'KB' : 'Docs'
        lines.push(`- [${tag}] [${article.title}](${article.url})`)
      })
      lines.push('')
    }
  }

  const trimmedLog = redactedInput.text.trim()
  if (trimmedLog) {
    const fence = safeFence(trimmedLog)
    lines.push(`### Input log${redact ? ' (redacted)' : ''}`)
    lines.push('')
    lines.push(`${fence}text`)
    lines.push(trimmedLog)
    lines.push(fence)
  }

  return {
    markdown: lines.join('\n').trimEnd() + '\n',
    redaction: { counts: redactedInput.counts, total: redactedInput.total },
  }
}
