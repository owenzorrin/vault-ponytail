// Accuracy eval for the matcher and the related-article ranking.
//
//   npm run eval                         print the scores and every failing case
//   npm run eval -- --check              compare with eval/baseline.json; exit 1 on regressions
//   npm run eval -- --check --baseline F compare with baseline file F instead of eval/baseline.json
//   npm run eval -- --update             write current results to eval/baseline.json (refuses if any case regressed)
//   npm run eval -- --update --force     overwrite eval/baseline.json even when cases regressed
//   npm run eval -- --json FILE          write per-case details to FILE
//
// Runs through vite-node so the app's JSON imports work unchanged.
import { readFileSync, writeFileSync, appendFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { analyze, inferLogContext } from '../src/matcher.js'
import { rankArticles, rankArticlesForRawLog } from '../src/articles.js'
import {
  applyBaselineUpdate,
  assignHoldout,
  compareBaseline,
  evaluateLabeledCase,
  formatExpected,
  isCurated,
  mergeBaselines,
  scores,
} from './lib.js'

const here = dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const flag = (name) => args.includes(name)
const option = (name) => {
  const i = args.indexOf(name)
  return i >= 0 && i + 1 < args.length ? args[i + 1] : null
}
const options = (name) => {
  const out = []
  for (let i = 0; i < args.length; i++) {
    if (args[i] === name && i + 1 < args.length) out.push(args[i + 1])
  }
  return out
}

const load = (file) => JSON.parse(readFileSync(join(here, 'cases', file), 'utf8')).cases
const labeled = load('github-issues.json')
const healthy = load('healthy-lines.json')
const holdout = assignHoldout([...labeled, ...healthy])

// Every catalog version, as if no version were selected: the cases span Vault 0.x to 1.20.
const run = (input) => analyze(input, { limit: Infinity, vaultVersion: null })

// The articles the UI shows first: the top card's related articles, or the no-match panel's.
function shownArticles(input, results) {
  const top = results[0]
  if (top) return rankArticles(top.entry, top.matchedLines.join('\n'))
  return rankArticlesForRawLog(input, { subsystem: inferLogContext(input).subsystem, limit: 5 })
}

const details = []
for (const c of labeled) {
  const results = run(c.input)
  const d = evaluateLabeledCase(c, results, { holdout: holdout.has(c.id) })
  if (c.docs) {
    const urls = shownArticles(c.input, results).map((a) => a.article.url)
    d.docsPass = c.docs.some((frag) => urls.some((u) => u.includes(frag)))
  }
  details.push(d)
}
for (const c of healthy) {
  const results = run(c.input)
  const curated = results.filter(isCurated).map((r) => r.entry.id)
  details.push({ id: c.id, set: 'healthy', holdout: holdout.has(c.id), got: curated.slice(0, 3), pass: curated.length === 0, source: c.source })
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
    const note = d.pass && d.docsPass === false ? ' (docs only)' : ''
    lines.push(`| [${d.id}](${d.source})${note} | ${formatExpected(d)} | ${d.got.join(', ') || '(none)'} |`)
  }
  lines.push('')
}

// Ratchet: the baseline records which cases pass. A case that passed and now fails is a regression.
const defaultBaselinePath = join(here, 'baseline.json')
const baselineArgs = options('--baseline')
const checkBaselinePaths = baselineArgs.length ? baselineArgs : [defaultBaselinePath]
const checkBaselineLabel = baselineArgs.length ? baselineArgs.join(', ') : 'eval/baseline.json'
const current = Object.fromEntries(details.map((d) => [d.id, 'docsPass' in d ? { pass: d.pass, docs: d.docsPass } : { pass: d.pass }]))
let exitCode = 0
let reportedRegressions = false

if (flag('--check')) {
  const base = mergeBaselines(checkBaselinePaths.map((p) => JSON.parse(readFileSync(p, 'utf8')).cases))
  const { regressed, improved, added } = compareBaseline(base, current)
  if (regressed.length) {
    exitCode = 1
    reportedRegressions = true
    lines.push(`### Regressions (${regressed.length})`, '', `These cases passed in \`${checkBaselineLabel}\` and fail now:`, '', ...regressed.map((r) => `- ${r}`), '')
  }
  if (improved.length || added.length) {
    lines.push(`Fixed ${improved.length} case(s)${added.length ? `, ${added.length} new case(s)` : ''}. Run \`npm run eval -- --update\` and commit \`eval/baseline.json\` to lock them in.`, '')
  }
  if (!regressed.length) lines.push(`No regressions against \`${checkBaselineLabel}\`.`, '')
}
if (flag('--update')) {
  const { written, regressed } = applyBaselineUpdate(defaultBaselinePath, current, { force: flag('--force') })
  if (!written) {
    exitCode = 1
    if (!reportedRegressions) {
      lines.push(`### Regressions (${regressed.length})`, '', 'These cases passed in `eval/baseline.json` and fail now:', '', ...regressed.map((r) => `- ${r}`), '')
    }
    lines.push('Refused to overwrite `eval/baseline.json` because previously passing case(s) regressed. Fix the regressions (or pass `--force` if a label changed intentionally).', '')
  } else {
    lines.push('Wrote `eval/baseline.json`.', '')
  }
}
const jsonOut = option('--json')
if (jsonOut) writeFileSync(jsonOut, `${JSON.stringify(details, null, 2)}\n`)

const report = lines.join('\n')
console.log(report)
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${report}\n`)
process.exitCode = exitCode
