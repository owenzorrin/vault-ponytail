// Accuracy eval for the matcher and the related-article ranking.
//
//   npm run eval                 print the scores and every failing case
//   npm run eval -- --check      also compare with eval/baseline.json; exit 1 if a case that passed now fails
//   npm run eval -- --update     write the current per-case results to eval/baseline.json
//   npm run eval -- --json FILE  write per-case details to FILE
//
// Runs through vite-node so the app's JSON imports work unchanged.
import { readFileSync, writeFileSync, appendFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { analyze, inferLogContext } from '../src/matcher.js'
import { rankArticles, rankArticlesForRawLog } from '../src/articles.js'

const here = dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const flag = (name) => args.includes(name)
const option = (name) => {
  const i = args.indexOf(name)
  return i >= 0 ? args[i + 1] : null
}

const load = (file) => JSON.parse(readFileSync(join(here, 'cases', file), 'utf8')).cases
const labeled = load('github-issues.json')
const healthy = load('healthy-lines.json')

// A fixed 1-in-5 holdout, chosen by a hash of the case id. Tune against the rest;
// a gain that doesn't show up on the holdout is overfitting.
function isHoldout(id) {
  let h = 0
  for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) >>> 0
  return h % 5 === 0
}

// Every catalog version, as if no version were selected: the cases span Vault 0.x to 1.20.
const run = (input) => analyze(input, { limit: Infinity, vaultVersion: null })
const isCurated = (r) => r && !r.entry.tier

// The articles the UI shows first: the top card's related articles, or the no-match panel's.
function shownArticles(input, results) {
  const top = results[0]
  if (top) return rankArticles(top.entry, top.matchedLines.join('\n'))
  return rankArticlesForRawLog(input, { subsystem: inferLogContext(input).subsystem, limit: 5 })
}

const details = []
for (const c of labeled) {
  const results = run(c.input)
  const ids = results.map((r) => r.entry.id)
  const got = ids.slice(0, 3)
  const d = { id: c.id, set: 'labeled', holdout: isHoldout(c.id), expect: c.expect, got, source: c.source }
  if (c.expect) {
    const ok = new Set([c.expect, ...(c.accept || [])])
    const rank = ids.indexOf(c.expect)
    d.top1 = ids[0] === c.expect
    d.pass = ok.has(ids[0])
    d.top3 = rank >= 0 && rank < 3
    d.rr = rank >= 0 ? 1 / (rank + 1) : 0
  } else {
    // No curated entry fits, so a curated card on top is a wrong answer.
    d.pass = !isCurated(results[0])
  }
  if (c.docs) {
    const urls = shownArticles(c.input, results).map((a) => a.article.url)
    d.docsPass = c.docs.some((frag) => urls.some((u) => u.includes(frag)))
  }
  details.push(d)
}
for (const c of healthy) {
  const results = run(c.input)
  const curated = results.filter(isCurated).map((r) => r.entry.id)
  details.push({ id: c.id, set: 'healthy', holdout: isHoldout(c.id), got: curated.slice(0, 3), pass: curated.length === 0, source: c.source })
}

const pct = (n, d) => (d === 0 ? 'n/a' : `${((100 * n) / d).toFixed(1)}% (${n}/${d})`)
const count = (xs, key) => xs.filter((x) => x[key]).length

function scores(rows) {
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
    ['No curated card when none fits', pct(count(noFit, 'pass'), noFit.length)],
    ['Healthy lines left alone', pct(count(ok, 'pass'), ok.length)],
    ['Expected KB/doc shown', pct(count(docs, 'docsPass'), docs.length)],
  ]
}

const all = scores(details)
const held = scores(details.filter((d) => d.holdout))
const lines = [
  '## Matcher accuracy',
  '',
  `${labeled.length} labeled snippets from hashicorp/vault issues, ${healthy.length} healthy lines.`,
  '',
  '| Metric | All cases | Holdout (1 in 5) |',
  '|---|---|---|',
  ...all.map(([k, v], i) => `| ${k} | ${v} | ${held[i][1]} |`),
  '',
]
const failures = details.filter((d) => !d.pass || d.docsPass === false)
if (failures.length) {
  lines.push(`### Failing cases (${failures.length})`, '', '| Case | Expected | Got (top 3) |', '|---|---|---|')
  for (const d of failures) {
    const expected = d.set === 'healthy' ? 'no curated match' : d.expect ?? 'no curated card'
    const note = d.pass && d.docsPass === false ? ' (docs only)' : ''
    lines.push(`| [${d.id}](${d.source})${note} | ${expected} | ${d.got.join(', ') || '(none)'} |`)
  }
  lines.push('')
}

// Ratchet: the baseline records which cases pass. A case that passed and now fails is a regression.
const baselinePath = join(here, 'baseline.json')
const current = Object.fromEntries(details.map((d) => [d.id, 'docsPass' in d ? { pass: d.pass, docs: d.docsPass } : { pass: d.pass }]))
let exitCode = 0
if (flag('--check')) {
  const base = JSON.parse(readFileSync(baselinePath, 'utf8')).cases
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
  if (regressed.length) {
    exitCode = 1
    lines.push(`### Regressions (${regressed.length})`, '', 'These cases passed in `eval/baseline.json` and fail now:', '', ...regressed.map((r) => `- ${r}`), '')
  }
  if (improved.length || added.length) {
    lines.push(`Fixed ${improved.length} case(s)${added.length ? `, ${added.length} new case(s)` : ''}. Run \`npm run eval -- --update\` and commit \`eval/baseline.json\` to lock them in.`, '')
  }
  if (!regressed.length) lines.push('No regressions against `eval/baseline.json`.', '')
}
if (flag('--update')) {
  writeFileSync(baselinePath, `${JSON.stringify({ cases: current }, null, 1)}\n`)
  lines.push('Wrote `eval/baseline.json`.', '')
}
const jsonOut = option('--json')
if (jsonOut) writeFileSync(jsonOut, `${JSON.stringify(details, null, 2)}\n`)

const report = lines.join('\n')
console.log(report)
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${report}\n`)
process.exitCode = exitCode
