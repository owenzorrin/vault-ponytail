import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { normalize } from '../src/matcher.js'

export function hashString(str) {
  let h = 0
  for (const ch of str) h = (h * 31 + ch.charCodeAt(0)) >>> 0
  return h
}

// Group cases by source issue and shared normalized diagnostic lines so duplicates
// never straddle the tuning/holdout boundary. Each connected component is assigned
// deterministically to the 1-in-5 holdout by hashing its canonical (smallest) case id.
export function assignHoldout(cases) {
  const parent = new Map(cases.map((c) => [c.id, c.id]))
  const find = (x) => {
    while (parent.get(x) !== x) {
      parent.set(x, parent.get(parent.get(x)))
      x = parent.get(x)
    }
    return x
  }
  const union = (a, b) => {
    const ra = find(a)
    const rb = find(b)
    if (ra === rb) return
    if (ra < rb) parent.set(rb, ra)
    else parent.set(ra, rb)
  }

  const byKey = new Map()
  const link = (key, id) => {
    if (!key) return
    if (byKey.has(key)) union(byKey.get(key), id)
    else byKey.set(key, id)
  }

  for (const c of cases) {
    if (c.source) link(`src:${c.source}`, c.id)
    for (const line of new Set(normalize(c.input))) {
      link(`line:${line.toLowerCase()}`, c.id)
    }
  }

  const holdout = new Set()
  for (const c of cases) {
    if (hashString(find(c.id)) % 5 === 0) holdout.add(c.id)
  }
  return holdout
}

// Check that no source issue or normalized diagnostic line appears in both splits.
export function findSplitLeaks(cases, holdout) {
  const leaks = []
  const byKey = new Map()
  const record = (key, id) => {
    if (!key) return
    const split = holdout.has(id) ? 'holdout' : 'tuning'
    const entry = byKey.get(key)
    if (!entry) {
      byKey.set(key, { split, ids: [id] })
    } else {
      entry.ids.push(id)
      if (entry.split !== split && !entry.leaked) {
        entry.leaked = true
        leaks.push({ key, ids: entry.ids })
      }
    }
  }

  for (const c of cases) {
    if (c.source) record(`src:${c.source}`, c.id)
    for (const line of new Set(normalize(c.input))) {
      record(`line:${line.toLowerCase()}`, c.id)
    }
  }
  return leaks
}

export const isCurated = (r) => Boolean(r && !r.entry.tier)

export function evaluateLabeledCase(c, results, { holdout = false } = {}) {
  const ids = results.map((r) => r.entry.id)
  const got = ids.slice(0, 3)
  const accept = c.accept || []
  const d = { id: c.id, set: 'labeled', holdout, expect: c.expect, accept, got, source: c.source }
  if (c.expect) {
    const ok = new Set([c.expect, ...accept])
    const rank = ids.indexOf(c.expect)
    d.top1 = ids[0] === c.expect
    d.pass = ok.has(ids[0])
    d.top3 = rank >= 0 && rank < 3
    d.rr = rank >= 0 ? 1 / (rank + 1) : 0
  } else {
    // No curated entry is required; a non-curated top result or a listed fallback in accept passes.
    const ok = new Set(accept)
    d.noCurated = !isCurated(results[0])
    d.pass = d.noCurated || ok.has(ids[0])
  }
  return d
}

export function formatExpected(d) {
  if (d.set === 'healthy') return 'no curated match'
  if (d.expect) return d.expect
  return d.accept?.length ? `no curated card (or ${d.accept.join(', ')})` : 'no curated card'
}

const pct = (n, d) => (d === 0 ? 'n/a' : `${((100 * n) / d).toFixed(1)}% (${n}/${d})`)
const count = (xs, key) => xs.filter((x) => x[key]).length

export function scores(rows) {
  const withLabel = rows.filter((d) => d.set === 'labeled' && d.expect)
  const noFit = rows.filter((d) => d.set === 'labeled' && !d.expect)
  const ok = rows.filter((d) => d.set === 'healthy')
  const docs = rows.filter((d) => 'docsPass' in d)
  const mrr = withLabel.length ? withLabel.reduce((s, d) => s + d.rr, 0) / withLabel.length : 0
  return [
    ['Top-1 exact', pct(count(withLabel, 'top1'), withLabel.length)],
    ['Top-1 acceptable', pct(count(withLabel, 'pass'), withLabel.length)],
    ['Top-3 contains expected', pct(count(withLabel, 'top3'), withLabel.length)],
    ['Mean reciprocal rank', withLabel.length ? mrr.toFixed(3) : 'n/a'],
    ['No curated card when none fits', pct(count(noFit, 'noCurated'), noFit.length)],
    ['Healthy lines left alone', pct(count(ok, 'pass'), ok.length)],
    ['Expected KB/doc shown', pct(count(docs, 'docsPass'), docs.length)],
  ]
}

export function readBaseline(filePath) {
  const data = JSON.parse(readFileSync(filePath, 'utf8'))
  if (!data || typeof data !== 'object' || Array.isArray(data) || !data.cases || typeof data.cases !== 'object' || Array.isArray(data.cases)) {
    throw new Error(`Invalid baseline file "${filePath}": expected a JSON object with a "cases" map`)
  }
  return data.cases
}

export function mergeBaselines(baselines) {
  const merged = {}
  for (const base of baselines) {
    for (const [id, entry] of Object.entries(base || {})) {
      if (!merged[id]) {
        merged[id] = { ...entry }
        continue
      }
      for (const k of ['pass', 'docs']) {
        if (entry[k] === true) merged[id][k] = true
        else if (entry[k] === false && merged[id][k] === undefined) merged[id][k] = false
      }
    }
  }
  return merged
}

export function compareBaseline(base, current) {
  const regressed = []
  const improved = []
  for (const [id, now] of Object.entries(current)) {
    const was = base[id]
    if (!was) continue
    for (const k of ['pass', 'docs']) {
      if (was[k] === true && now[k] === false) regressed.push(`${id} (${k === 'pass' ? 'match' : 'docs'})`)
      if (was[k] === false && now[k] === true) improved.push(`${id} (${k === 'pass' ? 'match' : 'docs'})`)
    }
  }
  const added = Object.keys(current).filter((id) => !(id in base))
  return { regressed, improved, added }
}

export function applyBaselineUpdate(baselinePath, current, { force = false } = {}) {
  const base = existsSync(baselinePath) ? readBaseline(baselinePath) : {}
  const diff = compareBaseline(base, current)
  if (diff.regressed.length && !force) {
    return { written: false, ...diff }
  }
  writeFileSync(baselinePath, `${JSON.stringify({ cases: current }, null, 1)}\n`)
  return { written: true, ...diff }
}
