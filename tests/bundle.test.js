import { describe, expect, it } from 'vitest'
import { hasValidTarHeader, parseTar } from '../src/tarReader.js'
import { readUploadedFile } from '../src/fileLoader.js'
import {
  buildSampleDebugBundle,
  inspectBundle,
  tryInspectStandaloneJson,
} from '../src/bundleInspector.js'
import { buildTicketMarkdown } from '../src/exportMarkdown.js'

function writeStr(buf, offset, str, maxLen) {
  const bytes = new TextEncoder().encode(str)
  buf.set(bytes.subarray(0, maxLen), offset)
}

function makeTar(entries) {
  const blocks = []
  for (const { name, content } of entries) {
    const data = typeof content === 'string' ? new TextEncoder().encode(content) : content
    const header = new Uint8Array(512)
    writeStr(header, 0, name, 100)
    writeStr(header, 100, '0000644\0', 8)
    writeStr(header, 108, '0000000\0', 8)
    writeStr(header, 116, '0000000\0', 8)
    writeStr(header, 124, `${data.length.toString(8).padStart(11, '0')}\0`, 12)
    writeStr(header, 136, '00000000000\0', 12)
    header.fill(32, 148, 156)
    header[156] = 48 // '0' regular file
    writeStr(header, 257, 'ustar\0', 6)
    writeStr(header, 263, '00', 2)

    let checksum = 0
    for (let i = 0; i < 512; i++) checksum += header[i]
    writeStr(header, 148, `${checksum.toString(8).padStart(6, '0')}\0 `, 8)

    blocks.push(header)
    if (data.length > 0) {
      const padded = new Uint8Array(Math.ceil(data.length / 512) * 512)
      padded.set(data, 0)
      blocks.push(padded)
    }
  }
  blocks.push(new Uint8Array(1024)) // EOF marker

  const total = blocks.reduce((s, b) => s + b.length, 0)
  const out = new Uint8Array(total)
  let pos = 0
  for (const b of blocks) {
    out.set(b, pos)
    pos += b.length
  }
  return out
}

async function gzipBytes(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip'))
  const buf = await new Response(stream).arrayBuffer()
  return new Uint8Array(buf)
}

function makeFakeFile(bytes, name) {
  const blob = new Blob([bytes])
  return {
    name,
    size: blob.size,
    slice: (start, end) => blob.slice(start, end),
    stream: () => blob.stream(),
  }
}

describe('tarReader & readUploadedFile', () => {
  it('parses ustar tar archives, extracts JSON/logs, and lists binary files without decoding them', () => {
    const tar = makeTar([
      { name: 'vault-debug/server_status.json', content: JSON.stringify({ initialized: true, sealed: false }) },
      { name: 'vault-debug/vault.log', content: '2026-12-04T09:00:00Z [ERROR] core: sealed' },
      { name: 'vault-debug/goroutines.prof', content: new Uint8Array([0, 1, 2, 3, 4]) },
    ])
    expect(hasValidTarHeader(tar, 0)).toBe(true)
    const { entries, files } = parseTar(tar)
    expect(files.map((f) => f.path)).toEqual([
      'vault-debug/server_status.json',
      'vault-debug/vault.log',
      'vault-debug/goroutines.prof',
    ])
    expect(entries.map((e) => e.path)).toEqual([
      'vault-debug/server_status.json',
      'vault-debug/vault.log',
    ])
  })

  it('auto-detects .tar.gz bundles vs plain .log.gz files in readUploadedFile', async () => {
    const tar = makeTar([
      { name: 'vault-debug/server_status.json', content: JSON.stringify({ initialized: true, sealed: true }) },
      { name: 'vault-debug/vault.log', content: '2026-12-04T09:00:00Z [ERROR] core: failed to unseal' },
    ])
    const tgz = await gzipBytes(tar)
    const bundleRes = await readUploadedFile(makeFakeFile(tgz, 'vault-debug.tar.gz'))
    expect(bundleRes.kind).toBe('bundle')
    expect(bundleRes.gzip).toBe(true)
    expect(bundleRes.entries).toHaveLength(2)

    const plainGz = await gzipBytes(new TextEncoder().encode('2026-12-04T09:00:00Z [ERROR] core: Vault is sealed\n'))
    const logRes = await readUploadedFile(makeFakeFile(plainGz, 'vault.log.gz'))
    expect(logRes.kind).toBe('log')
    expect(logRes.gzip).toBe(true)
    expect(logRes.text).toContain('Vault is sealed')
  })
})

describe('inspectBundle', () => {
  it('flags sealed node, replication lag/disconnect, Raft issues, license expiry, config, host, and metrics', () => {
    const nowMs = Date.parse('2026-12-04T10:00:00Z')
    const report = inspectBundle(
      [
        {
          path: 'vault-debug/index.json',
          text: JSON.stringify({ vault_version: '1.18.2+ent', duration_seconds: 60, targets: ['server-status'] }),
        },
        {
          path: 'vault-debug/server_status.json',
          text: JSON.stringify([{ initialized: true, sealed: true, ha_enabled: true, cluster_name: 'prod-1', version: '1.18.2+ent' }]),
        },
        {
          path: 'vault-debug/replication_status.json',
          text: JSON.stringify({
            data: {
              dr: {
                mode: 'secondary',
                connection_state: 'transient_failure',
                primary_cluster_addr: 'https://10.20.30.40:8201',
                last_wal: 1000,
                last_remote_wal: 9000,
              },
            },
          }),
        },
        {
          path: 'vault-debug/raft_autopilot.json',
          text: JSON.stringify({
            healthy: false,
            failure_tolerance: 0,
            voters: ['v1', 'v2'],
            servers: { v1: { id: 'v1', healthy: true }, v2: { id: 'v2', healthy: false } },
          }),
        },
        {
          path: 'vault-debug/license_status.json',
          text: JSON.stringify({ data: { autoloaded: { expiration_time: '2026-12-10T00:00:00Z' } } }),
        },
        {
          path: 'vault-debug/config.json',
          text: JSON.stringify({
            sanitized: {
              storage: { type: 'file' },
              raw_storage_endpoint: true,
              listeners: [{ config: { tls_disable: true } }],
            },
          }),
        },
        {
          path: 'vault-debug/host_info.json',
          text: JSON.stringify({
            host: { hostname: 'vault-01', platform: 'ubuntu', platformVersion: '22.04' },
            memory: { total: 16e9, available: 1e9, usedPercent: 93.5 },
            disk: [{ path: '/opt/vault', total: 100e9, free: 5e9, usedPercent: 95.0 }],
          }),
        },
        {
          path: 'vault-debug/metrics.json',
          text: JSON.stringify([
            {
              Gauges: [{ Name: 'vault.runtime.num_goroutines', Value: 12500 }],
              Counters: [{ Name: 'vault.audit.log_request_failure', Count: 100, Sum: 3 }],
            },
          ]),
        },
        {
          path: 'vault-debug/vault.log',
          text: '2026-12-04T09:59:00Z [ERROR] core: Vault is sealed',
        },
      ],
      { name: 'vault-debug.tar.gz', nowMs },
    )

    expect(report.summary.bundleType).toBe('vault debug')
    expect(report.summary.vaultVersion).toBe('1.18.2+ent')
    expect(report.summary.hostname).toBe('vault-01')
    expect(report.logEntries).toHaveLength(1)

    const titles = report.findings.map((f) => f.title)
    expect(titles.some((t) => t.includes('Vault node is sealed'))).toBe(true)
    expect(titles.some((t) => t.includes('DR replication secondary disconnected'))).toBe(true)
    expect(titles.some((t) => t.includes('WAL lag'))).toBe(true)
    expect(titles.some((t) => t.includes('Raft Autopilot reports unhealthy'))).toBe(true)
    expect(titles.some((t) => t.includes('Raft failure tolerance is 0'))).toBe(true)
    expect(titles.some((t) => t.includes('Even number of Raft voters'))).toBe(true)
    expect(titles.some((t) => t.includes('license expires in'))).toBe(true)
    expect(titles.some((t) => t.includes('TLS disabled'))).toBe(true)
    expect(titles.some((t) => t.includes('raw_storage_endpoint'))).toBe(true)
    expect(titles.some((t) => t.includes('Host memory critically high'))).toBe(true)
    expect(titles.some((t) => t.includes('Disk nearly full'))).toBe(true)
    expect(titles.some((t) => t.includes('Very high goroutine count'))).toBe(true)
    expect(titles.some((t) => t.includes('Audit log write failures'))).toBe(true)
  })

  it('parses hcdiag manifest.json + results.json and extracts journald logs', () => {
    const report = inspectBundle([
      {
        path: 'hcdiag/manifest.json',
        text: JSON.stringify({ hcdiag_version: '0.5.0', product: 'vault', product_version: '1.17.5' }),
      },
      {
        path: 'hcdiag/results.json',
        text: JSON.stringify({
          'GET /v1/sys/health': { result: { initialized: true, sealed: false, version: '1.17.5', ha_enabled: true } },
          'journald': { result: '2026-12-04T09:00:00Z [WARN] storage.raft: heartbeat timeout reached' },
        }),
      },
    ])
    expect(report.summary.bundleType).toBe('hcdiag')
    expect(report.summary.vaultVersion).toBe('1.17.5')
    expect(report.counts.ok).toBeGreaterThanOrEqual(1)
    expect(report.logEntries).toHaveLength(1)
    expect(report.logEntries[0].text).toContain('heartbeat timeout reached')
  })

  it('detects standalone Vault diagnostic JSON without hijacking Vault JSON logs', () => {
    const healthJson = JSON.stringify({ initialized: true, sealed: true, version: '1.18.0' })
    const standalone = tryInspectStandaloneJson('server_status.json', healthJson)
    expect(standalone).not.toBeNull()
    expect(standalone.findings.some((f) => f.title.includes('sealed'))).toBe(true)

    const jsonLogLine = JSON.stringify({ '@level': 'error', '@module': 'core', '@message': 'Vault is sealed' })
    expect(tryInspectStandaloneJson('vault.json', jsonLogLine)).toBeNull()
  })

  it('includes redacted bundle inspection in Ticket Markdown export and sample bundle works', () => {
    const sample = buildSampleDebugBundle()
    expect(sample.counts.critical).toBeGreaterThan(0)
    expect(sample.logEntries).toHaveLength(1)

    const { markdown, redaction } = buildTicketMarkdown({
      rawInput: '',
      results: [],
      redact: true,
      fileName: 'sample-vault-debug.tar.gz',
      bundle: sample,
    })
    expect(markdown).toContain('### Debug Bundle Inspection (vault debug)')
    expect(markdown).not.toContain('10.0.1.10')
    expect(markdown).toContain('REDACTED')
    expect(markdown).not.toContain('No exact error pattern matched')
    expect(redaction.total).toBeGreaterThan(0)
  })

  it('handles nested vault debug server_status/config, healthy audit metrics, nested hcdiag results, nested VaultDebug.tar.gz, IPv6 redaction, and Markdown escaping', async () => {
    // Nested server_status + array config + healthy audit metric (Count > 0, Sum === 0)
    const report = inspectBundle([
      {
        path: 'vault-debug/server_status.json',
        text: JSON.stringify([
          { timestamp: '2026-12-04T09:00:00Z', health: { initialized: true, sealed: true, version: '1.19.0' }, seal: { sealed: true } },
        ]),
      },
      {
        path: 'vault-debug/config.json',
        text: JSON.stringify([
          { timestamp: '2026-12-04T09:00:00Z', config: { listeners: [{ config: { tls_disable: true } }] } },
        ]),
      },
      {
        path: 'vault-debug/metrics.json',
        text: JSON.stringify([
          { Samples: [{ Name: 'vault.audit.log_request_failure', Count: 500, Sum: 0 }] },
        ]),
      },
      {
        path: 'vault-debug/replication_status.json',
        text: JSON.stringify({
          data: {
            dr: {
              mode: 'secondary',
              connection_state: 'transient_failure',
              primary_cluster_addr: 'https://[2001:db8::1]:8201 [click](https://evil.example)',
            },
          },
        }),
      },
    ])
    expect(report.findings.some((f) => f.title.includes('Vault node is sealed'))).toBe(true)
    expect(report.findings.some((f) => f.title.includes('TLS disabled'))).toBe(true)
    expect(report.findings.some((f) => f.title.includes('Audit log write failures'))).toBe(false)

    // Markdown export escapes injected links and redacts IPv6
    const { markdown } = buildTicketMarkdown({ rawInput: '', results: [], redact: true, bundle: report })
    expect(markdown).not.toContain('2001:db8::1')
    expect(markdown).not.toContain('[click](https://evil.example)')
    expect(markdown).toContain('\\[click\\]\\(https://evil.example\\)')

    // Nested hcdiag results.json under vault key
    const hcReport = inspectBundle([
      { path: 'hcdiag/manifest.json', text: JSON.stringify({ hcdiag_version: '0.5.0', product: 'vault' }) },
      {
        path: 'hcdiag/results.json',
        text: JSON.stringify({
          vault: {
            'GET /v1/sys/health': { status: 'SUCCESS', result: { body: { initialized: true, sealed: true, version: '1.18.1' } } },
          },
        }),
      },
    ])
    expect(hcReport.findings.some((f) => f.title.includes('Vault node is sealed'))).toBe(true)

    // Nested VaultDebug.tar.gz and vault-logs.tar.gz inside outer hcdiag.tar.gz
    const innerTar = makeTar([
      { name: 'vault-debug/server_status.json', content: JSON.stringify([{ health: { initialized: true, sealed: true } }]) },
      { name: 'vault-debug/vault.log', content: '2026-12-04T09:00:00Z [ERROR] core: Vault is sealed' },
    ])
    const innerTgz = await gzipBytes(innerTar)
    const innerLogsTar = makeTar([
      { name: 'logs/error.log', content: '2026-12-04T09:01:00Z [ERROR] storage.raft: failed to commit' },
    ])
    const innerLogsTgz = await gzipBytes(innerLogsTar)
    const outerTar = makeTar([
      { name: 'hcdiag/manifest.json', content: JSON.stringify({ hcdiag_version: '0.5.0', product: 'vault' }) },
      { name: 'hcdiag/VaultDebug.tar.gz', content: innerTgz },
      { name: 'hcdiag/vault-logs.tar.gz', content: innerLogsTgz },
    ])
    const outerTgz = await gzipBytes(outerTar)
    const loaded = await readUploadedFile(makeFakeFile(outerTgz, 'hcdiag.tar.gz'))
    expect(loaded.kind).toBe('bundle')
    expect(loaded.entries.some((e) => e.path.endsWith('server_status.json'))).toBe(true)
    expect(loaded.entries.some((e) => e.path.endsWith('vault.log'))).toBe(true)
    expect(loaded.entries.some((e) => e.path.endsWith('logs/error.log'))).toBe(true)

    // Single-line JSON log output in hcdiag results is preserved as raw log text
    const singleJsonLog = '{"@level":"error","@message":"core: Vault is sealed"}'
    const hcLogReport = inspectBundle([
      {
        path: 'hcdiag/results.json',
        text: JSON.stringify({
          vault: {
            'journalctl -u vault': { status: 'SUCCESS', result: singleJsonLog },
          },
        }),
      },
    ])
    expect(hcLogReport.logEntries).toHaveLength(1)
    expect(hcLogReport.logEntries[0].text).toBe(singleJsonLog)

    // Tar member whose declared header size exceeds 50 MiB still extracts available prefix as truncated
    const bigHeaderTar = makeTar([{ name: 'vault-debug/vault.log', content: 'line1\nline2\n' }])
    // Overwrite octal size field (offset 124, 11 octal digits + NUL) with 60 MiB (0360000000 octal) and recompute checksum
    const bigOctal = (60 * 1024 * 1024).toString(8).padStart(11, '0')
    for (let i = 0; i < 11; i++) bigHeaderTar[124 + i] = bigOctal.charCodeAt(i)
    bigHeaderTar[135] = 0
    for (let i = 148; i < 156; i++) bigHeaderTar[i] = 0x20
    let sum = 0
    for (let i = 0; i < 512; i++) sum += bigHeaderTar[i]
    const chk = sum.toString(8).padStart(6, '0')
    for (let i = 0; i < 6; i++) bigHeaderTar[148 + i] = chk.charCodeAt(i)
    bigHeaderTar[154] = 0
    bigHeaderTar[155] = 0x20
    const parsedBig = parseTar(bigHeaderTar)
    expect(parsedBig.entries).toHaveLength(1)
    expect(parsedBig.entries[0].path).toBe('vault-debug/vault.log')
    expect(parsedBig.entries[0].truncated).toBe(true)
    expect(parsedBig.entries[0].text).toContain('line1')
  })
})
