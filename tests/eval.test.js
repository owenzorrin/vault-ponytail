import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  applyBaselineUpdate,
  assignHoldout,
  compareBaseline,
  evaluateLabeledCase,
  findSplitLeaks,
  formatExpected,
  mergeBaselines,
  readBaseline,
  scores,
} from '../eval/lib.js'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

describe('eval: expect: null with accept fallbacks', () => {
  const baseCase = {
    id: 'gh-11276-2',
    expect: null,
    accept: ['token-quota-exceeded'],
    source: 'https://github.com/hashicorp/vault/issues/11276',
  }

  it('passes when top result is non-curated (Tier 2 or no match)', () => {
    const tier2 = evaluateLabeledCase(baseCase, [{ entry: { id: 'auto-lease-warn', tier: 2 } }])
    expect(tier2.pass).toBe(true)
    expect(tier2.noCurated).toBe(true)

    const none = evaluateLabeledCase(baseCase, [])
    expect(none.pass).toBe(true)
    expect(none.noCurated).toBe(true)
  })

  it('passes when top curated result is listed in accept, while keeping noCurated literal', () => {
    const accepted = evaluateLabeledCase(baseCase, [{ entry: { id: 'token-quota-exceeded' } }])
    expect(accepted.pass).toBe(true)
    expect(accepted.noCurated).toBe(false)

    const metric = scores([accepted]).find(([name]) => name === 'No curated card when none fits')
    expect(metric[1]).toBe('0.0% (0/1)')
  })

  it('fails when top curated result is not listed in accept and includes accept in expected label', () => {
    const wrong = evaluateLabeledCase(baseCase, [{ entry: { id: 'transit-invalid-ciphertext' } }])
    expect(wrong.pass).toBe(false)
    expect(wrong.noCurated).toBe(false)
    expect(formatExpected(wrong)).toBe('no curated card (or token-quota-exceeded)')
  })
})

describe('eval: baseline ratchet and --update protection', () => {
  it('refuses to overwrite baseline when a change both fixes and regresses cases', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vault-ponytail-eval-'))
    try {
      const baselinePath = join(dir, 'baseline.json')
      const initial = {
        cases: {
          'gh-6641-2': { pass: false },
          'info-0': { pass: true },
          'gh-7085-1': { pass: true, docs: true },
        },
      }
      writeFileSync(baselinePath, `${JSON.stringify(initial, null, 1)}\n`)

      const current = {
        'gh-6641-2': { pass: true },
        'info-0': { pass: false },
        'gh-7085-1': { pass: true, docs: false },
      }

      const result = applyBaselineUpdate(baselinePath, current)
      expect(result.written).toBe(false)
      expect(result.regressed).toEqual(['info-0 (match)', 'gh-7085-1 (docs)'])
      expect(result.improved).toEqual(['gh-6641-2 (match)'])
      expect(JSON.parse(readFileSync(baselinePath, 'utf8'))).toEqual(initial)

      const forced = applyBaselineUpdate(baselinePath, current, { force: true })
      expect(forced.written).toBe(true)
      expect(JSON.parse(readFileSync(baselinePath, 'utf8')).cases).toEqual(current)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('writes baseline when cases only improve or are newly added', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vault-ponytail-eval-'))
    try {
      const baselinePath = join(dir, 'baseline.json')
      writeFileSync(baselinePath, `${JSON.stringify({ cases: { 'case-a': { pass: false }, 'case-b': { pass: true } } }, null, 1)}\n`)

      const current = {
        'case-a': { pass: true },
        'case-b': { pass: true },
        'case-c': { pass: true },
      }
      const result = applyBaselineUpdate(baselinePath, current)
      expect(result.written).toBe(true)
      expect(result.regressed).toEqual([])
      expect(result.improved).toEqual(['case-a (match)'])
      expect(result.added).toEqual(['case-c'])
      expect(JSON.parse(readFileSync(baselinePath, 'utf8')).cases).toEqual(current)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('compareBaseline reports regressions, improvements, and additions', () => {
    const diff = compareBaseline(
      { a: { pass: true }, b: { pass: false }, c: { pass: true, docs: true } },
      { a: { pass: false }, b: { pass: true }, c: { pass: true, docs: false }, d: { pass: true } },
    )
    expect(diff.regressed).toEqual(['a (match)', 'c (docs)'])
    expect(diff.improved).toEqual(['b (match)'])
    expect(diff.added).toEqual(['d'])
  })

  it('mergeBaselines keeps any pass recorded in either PR or base baseline', () => {
    const base = { a: { pass: true }, b: { pass: false } }
    const pr = { a: { pass: false }, b: { pass: true }, c: { pass: true, docs: true } }
    const merged = mergeBaselines([pr, base])
    expect(merged).toEqual({
      a: { pass: true },
      b: { pass: true },
      c: { pass: true, docs: true },
    })
    const diff = compareBaseline(merged, {
      a: { pass: false },
      b: { pass: false },
      c: { pass: true, docs: false },
    })
    expect(diff.regressed).toEqual(['a (match)', 'b (match)', 'c (docs)'])
  })

  it('readBaseline throws on files missing a valid cases map', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vault-ponytail-eval-'))
    try {
      const reportPath = join(dir, 'report.json')
      writeFileSync(reportPath, JSON.stringify([{ id: 'gh-1', pass: true }]))
      expect(() => readBaseline(reportPath)).toThrow(/Invalid baseline file/)

      const emptyObjPath = join(dir, 'empty.json')
      writeFileSync(emptyObjPath, JSON.stringify({}))
      expect(() => readBaseline(emptyObjPath)).toThrow(/Invalid baseline file/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('eval: grouped holdout split', () => {
  it('keeps cases sharing a normalized diagnostic line or source issue in the same split', () => {
    const synthetic = [
      {
        id: 'gh-6641-2',
        source: 'https://github.com/hashicorp/vault/issues/6641',
        input: '2019-04-26T03:48:40.800Z [WARN]  core.cluster-listener: no TLS config found for ALPN: ALPN=[req_fw_sb-act_v1]',
      },
      {
        id: 'gh-10395-1',
        source: 'https://github.com/hashicorp/vault/issues/10395',
        input: '[WARN]  core.cluster-listener: no TLS config found for ALPN: ALPN=[req_fw_sb-act_v1]',
      },
      {
        id: 'gh-6641-1',
        source: 'https://github.com/hashicorp/vault/issues/6641',
        input: '2019-04-26T03:48:40.000Z [ERROR] core: some other error',
      },
    ]
    const holdout = assignHoldout(synthetic)
    expect(holdout.has('gh-6641-2')).toBe(holdout.has('gh-10395-1'))
    expect(holdout.has('gh-6641-1')).toBe(holdout.has('gh-6641-2'))
    expect(findSplitLeaks(synthetic, holdout)).toEqual([])
  })

  it('has zero source or normalized-line leaks across the real eval fixtures', () => {
    const labeled = JSON.parse(readFileSync(join(repoRoot, 'eval/cases/github-issues.json'), 'utf8')).cases
    const healthy = JSON.parse(readFileSync(join(repoRoot, 'eval/cases/healthy-lines.json'), 'utf8')).cases
    const all = [...labeled, ...healthy]
    const holdout = assignHoldout(all)

    expect(holdout.has('gh-6641-2')).toBe(holdout.has('gh-10395-1'))
    expect(findSplitLeaks(all, holdout)).toEqual([])
    expect(holdout.size).toBeGreaterThan(0)
    expect(holdout.size).toBeLessThan(all.length)
  })
})
