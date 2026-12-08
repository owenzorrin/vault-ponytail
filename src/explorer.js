import { appliesTo, catalog, getIndexedLogRecords, getTier2EntryById, tokenize } from './matcher.js'
import { getAllArticles } from './articles.js'

const indexedLogs = getIndexedLogRecords()
const allArticles = getAllArticles()

const catalogById = new Map(catalog.entries.map((e) => [e.id, e]))

// Precompute searchable text once for instant filtering
const indexedPlaybooks = catalog.entries.map((entry) => ({
  entry,
  searchBlob: [
    entry.id,
    entry.title,
    entry.subsystem,
    entry.location,
    entry.summary,
    ...(entry.internal_causes || []),
    ...(entry.external_causes || []),
    ...(entry.examples || []),
    ...(entry.troubleshooting_steps || []).map((s) => `${s.step} ${s.command || ''}`),
  ]
    .join(' ')
    .toLowerCase(),
  titleLower: entry.title.toLowerCase(),
  idLower: entry.id.toLowerCase(),
}))

const indexedLogSearch = indexedLogs.map((rec) => ({
  rec,
  searchBlob: `${rec.id} ${rec.title} ${rec.message} ${rec.subsystem} ${rec.location} ${rec.level}`.toLowerCase(),
  msgLower: rec.message.toLowerCase(),
}))

const indexedArticleSearch = allArticles.map((article) => ({
  article,
  titleLower: article.title.toLowerCase(),
  sectionLower: (article.section || '').toLowerCase(),
  searchBlob: `${article.title} ${article.section || ''} ${article.keywords || ''}`.toLowerCase(),
}))

export const EXPLORER_COUNTS = {
  playbooks: catalog.entries.length,
  enterprisePlaybooks: catalog.entries.filter((e) => e.enterprise).length,
  indexedLogs: indexedLogs.length,
  enterpriseLogs: indexedLogs.filter((r) => r.enterprise).length,
  articles: allArticles.length,
  kbArticles: allArticles.filter((a) => a.source === 'kb').length,
  docArticles: allArticles.filter((a) => a.source !== 'kb').length,
}

export const PLAYBOOK_SUBSYSTEMS = [...new Set(catalog.entries.map((e) => e.subsystem))].sort()
export const INDEXED_LOG_SUBSYSTEMS = [...new Set(indexedLogs.map((r) => r.subsystem))].sort()
export const ARTICLE_SECTIONS = [...new Set(allArticles.map((a) => a.section).filter(Boolean))].sort()

/**
 * Look up any playbook by ID (Tier 1 curated playbook or Tier 2 auto-indexed log template).
 */
export function findPlaybookById(id) {
  if (!id || typeof id !== 'string') return null
  const trimmed = id.trim()
  if (!trimmed) return null
  return catalogById.get(trimmed) || getTier2EntryById(trimmed) || null
}

function queryTerms(query) {
  const q = String(query ?? '').trim().toLowerCase()
  if (!q) return { phrase: '', parts: [], terms: [] }
  const rawParts = q.split(/\s+/).filter(Boolean)
  const alphaParts = rawParts.filter((p) => /[a-z0-9]/i.test(p))
  const parts = alphaParts.length > 0 ? alphaParts : rawParts
  const tok = tokenize(q)
  const terms = [...new Set([...parts, ...tok])]
  return { phrase: q, parts, terms }
}

function matchesAllParts(blob, parts) {
  return parts.every((part) => {
    if (blob.includes(part)) return true
    const stripped = part.replace(/^[^a-z0-9]+|[^a-z0-9]+$/gi, '')
    if (stripped && blob.includes(stripped)) return true
    const subWords = part.match(/[a-z0-9]+/gi)
    return Boolean(subWords && subWords.length > 1 && subWords.every((w) => blob.includes(w)))
  })
}

/**
 * Search and filter Tier 1 curated playbooks.
 */
export function searchPlaybooks({
  query = '',
  subsystem = 'all',
  location = 'all',
  enterpriseOnly = false,
  vaultVersion = null,
} = {}) {
  const { phrase, parts, terms } = queryTerms(query)
  const scored = []

  for (const item of indexedPlaybooks) {
    const { entry } = item
    if (subsystem !== 'all' && entry.subsystem !== subsystem) continue
    if (location !== 'all' && entry.location !== location) continue
    if (enterpriseOnly && !entry.enterprise) continue
    if (vaultVersion && !appliesTo(entry, vaultVersion)) continue

    if (!phrase) {
      scored.push({ entry, score: 0 })
      continue
    }

    if (!matchesAllParts(item.searchBlob, parts)) continue

    let score = 0
    if (item.idLower === phrase) score += 200
    else if (item.idLower.includes(phrase)) score += 90
    if (item.titleLower.includes(phrase)) score += 100
    else if (item.searchBlob.includes(phrase)) score += 45

    for (const t of terms) {
      if (item.titleLower.includes(t) || item.idLower.includes(t)) {
        score += 20
      } else if (item.searchBlob.includes(t)) {
        score += 8
      }
    }

    scored.push({ entry, score })
  }

  if (phrase) {
    scored.sort((a, b) => b.score - a.score || a.entry.title.localeCompare(b.entry.title))
  }
  return scored.map((s) => s.entry)
}

/**
 * Search and filter Tier 2 auto-indexed Vault & Enterprise log templates.
 */
export function searchIndexedLogs({
  query = '',
  subsystem = 'all',
  location = 'all',
  level = 'all',
  enterpriseOnly = false,
} = {}) {
  const { phrase, parts } = queryTerms(query)
  const scored = []

  for (const item of indexedLogSearch) {
    const { rec } = item
    if (subsystem !== 'all' && rec.subsystem !== subsystem) continue
    if (location !== 'all' && rec.location !== location) continue
    if (level !== 'all' && rec.level !== level) continue
    if (enterpriseOnly && !rec.enterprise) continue

    if (!phrase) {
      scored.push({ rec, score: 0 })
      continue
    }

    if (!matchesAllParts(item.searchBlob, parts)) continue
    let score = 10
    if (item.msgLower.includes(phrase)) score += 60
    if (rec.id.toLowerCase() === phrase) score += 150
    scored.push({ rec, score })
  }

  if (phrase) {
    scored.sort((a, b) => b.score - a.score || a.rec.message.localeCompare(b.rec.message))
  }
  return scored.map((s) => s.rec)
}

/**
 * Search and filter IBM Support KB articles and official Vault documentation pages.
 */
export function searchArticles({ query = '', source = 'all', section = 'all' } = {}) {
  const { phrase, parts } = queryTerms(query)
  const scored = []

  for (const item of indexedArticleSearch) {
    const { article } = item
    if (source !== 'all' && article.source !== source) continue
    if (section !== 'all' && article.section !== section) continue

    if (!phrase) {
      scored.push({ article, score: article.source === 'kb' ? 1 : 0 })
      continue
    }

    if (!matchesAllParts(item.searchBlob, parts)) continue
    let score = 0
    if (item.titleLower.includes(phrase)) score += 100
    else if (item.searchBlob.includes(phrase)) score += 35
    for (const p of parts) {
      const clean = p.replace(/^[^a-z0-9]+|[^a-z0-9]+$/gi, '') || p
      if (item.titleLower.includes(clean)) score += 20
      else if (item.sectionLower.includes(clean)) score += 10
      else score += 5
    }
    if (article.source === 'kb') score *= 1.15
    scored.push({ article, score })
  }

  if (phrase) {
    scored.sort((a, b) => b.score - a.score || a.article.title.localeCompare(b.article.title))
  }
  return scored.map((s) => s.article)
}

const VALID_TABS = new Set(['playbooks', 'logs', 'articles'])

/**
 * Parse window.location.hash into navigation state:
 * - #playbook=<id>
 * - #explore or #explore?tab=articles&q=raft
 * - anything else -> { view: 'analyze' }
 */
export function parseExplorerHash(hash) {
  const raw = String(hash ?? '').replace(/^#/, '').trim()
  if (!raw) return { view: 'analyze', playbookId: null, tab: 'playbooks', query: '' }

  if (raw.startsWith('playbook=')) {
    const encoded = raw.slice('playbook='.length).split('&')[0]
    let playbookId = ''
    try {
      playbookId = decodeURIComponent(encoded).trim()
    } catch {
      playbookId = encoded.trim()
    }
    if (playbookId) {
      const tab = playbookId.startsWith('auto-') ? 'logs' : 'playbooks'
      return { view: 'playbook', playbookId, tab, query: '' }
    }
  }

  if (raw === 'explore' || raw.startsWith('explore?')) {
    const qs = raw.includes('?') ? raw.slice(raw.indexOf('?') + 1) : ''
    const params = new URLSearchParams(qs)
    const tabParam = params.get('tab') || 'playbooks'
    const tab = VALID_TABS.has(tabParam) ? tabParam : 'playbooks'
    const query = params.get('q') || ''
    return { view: 'explore', playbookId: null, tab, query }
  }

  return { view: 'analyze', playbookId: null, tab: 'playbooks', query: '' }
}

export function buildPlaybookHash(id) {
  return `#playbook=${encodeURIComponent(String(id ?? '').trim())}`
}

export function buildExplorerHash({ tab = 'playbooks', query = '' } = {}) {
  const params = new URLSearchParams()
  if (tab && tab !== 'playbooks' && VALID_TABS.has(tab)) params.set('tab', tab)
  const q = String(query ?? '').trim()
  if (q) params.set('q', q)
  const qs = params.toString()
  return qs ? `#explore?${qs}` : '#explore'
}

export function buildPlaybookUrl(id, loc = typeof window !== 'undefined' ? window.location : null) {
  const hash = buildPlaybookHash(id)
  if (!loc) return hash
  const origin = loc.origin && loc.origin !== 'null' ? loc.origin : ''
  return `${origin}${loc.pathname || ''}${loc.search || ''}${hash}`
}
