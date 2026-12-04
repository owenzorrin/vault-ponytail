/**
 * Client-side inspector for HashiCorp `vault debug` and `hcdiag` bundles
 * as well as standalone Vault diagnostic JSON artifacts
 * (server_status.json, replication_status.json, config.json, host_info.json, metrics.json, etc.).
 */

import { formatBytes } from './fileLoader.js'

const SEVERITY_ORDER = { critical: 0, warning: 1, info: 2, ok: 3 }

function safeParseJson(text) {
  if (!text || typeof text !== 'string') return null
  const trimmed = text.trim()
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return null
  try {
    return JSON.parse(trimmed)
  } catch {
    return null
  }
}

function baseName(path) {
  return String(path || '').split('/').pop().toLowerCase()
}

function unwrapData(obj) {
  if (!obj || typeof obj !== 'object') return null
  if (obj.data && typeof obj.data === 'object' && !Array.isArray(obj.data)) return obj.data
  if (obj.result && typeof obj.result === 'object' && !Array.isArray(obj.result)) return obj.result
  return obj
}

function flattenServerStatusSnapshot(entry) {
  if (!entry || typeof entry !== 'object') return null
  const seal = entry.seal && typeof entry.seal === 'object' ? entry.seal : null
  const health = entry.health && typeof entry.health === 'object' ? entry.health : null
  if (seal || health) {
    return { ...entry, ...(seal || {}), ...(health || {}) }
  }
  return entry
}

function normalizeServerStatusList(parsed) {
  if (!parsed) return []
  if (Array.isArray(parsed)) {
    return parsed.map(flattenServerStatusSnapshot).filter(Boolean)
  }
  if (typeof parsed === 'object') {
    if (Array.isArray(parsed.data)) {
      return parsed.data.map(flattenServerStatusSnapshot).filter(Boolean)
    }
    const inner = flattenServerStatusSnapshot(unwrapData(parsed))
    if (inner && ('sealed' in inner || 'initialized' in inner || 'version' in inner || 'cluster_name' in inner)) {
      return [inner]
    }
  }
  return []
}

function isVaultLogJsonObject(obj) {
  return Boolean(obj && typeof obj === 'object' && !Array.isArray(obj) && ('@level' in obj || '@message' in obj || '@module' in obj))
}

function classifyJsonArtifact(name, parsed) {
  if (!parsed || typeof parsed !== 'object') return null
  if (isVaultLogJsonObject(parsed)) return null

  const lower = baseName(name)
  if (lower === 'index.json' || ('targets' in parsed && 'duration_seconds' in parsed)) return 'index'
  if (lower === 'manifest.json' && ('hcdiag_version' in parsed || 'product' in parsed)) return 'manifest'
  if (lower === 'results.json') return 'hcdiag_results'
  if (lower === 'server_status.json' || lower === 'health.json' || lower === 'seal_status.json') return 'server_status'
  if (lower === 'replication_status.json') return 'replication_status'
  if (lower === 'config.json' || lower === 'sanitized_config.json' || lower === 'server_config.json') return 'config'
  if (lower === 'host_info.json' || lower === 'host-info.json') return 'host_info'
  if (lower === 'metrics.json') return 'metrics'
  if (lower.includes('autopilot') || lower.includes('raft_config')) return 'raft_autopilot'
  if (lower.includes('license')) return 'license'

  // Schema-based fallback for arbitrary filenames (e.g. health-output.json)
  if (Array.isArray(parsed) && parsed.length > 0 && typeof parsed[0] === 'object') {
    const first = parsed[0]
    if ('sealed' in first || 'initialized' in first || 'health' in first || 'seal' in first) return 'server_status'
    if ('config' in first && typeof first.config === 'object') return 'config'
    if ('Gauges' in first || 'Counters' in first || 'Samples' in first) return 'metrics'
    if ('dr' in first || 'performance' in first) return 'replication_status'
  }
  const inner = unwrapData(parsed)
  if (!inner) return null
  if ('sealed' in inner && 'initialized' in inner) return 'server_status'
  if (('dr' in inner || 'performance' in inner) && (inner.dr?.mode || inner.performance?.mode)) return 'replication_status'
  if ('sanitized' in inner || ('listener' in inner && 'storage' in inner)) return 'config'
  if ('host' in inner && ('memory' in inner || 'cpu' in inner)) return 'host_info'
  if ('Gauges' in inner || 'Counters' in inner || 'Samples' in inner || 'Metrics' in inner) return 'metrics'
  if ('healthy' in inner && ('failure_tolerance' in inner || 'voters' in inner || 'servers' in inner)) return 'raft_autopilot'
  if ('autoloaded' in inner || 'expiration_time' in inner || 'termination_time' in inner) return 'license'

  return null
}

function unwrapHcdiagPayload(entry, { parseJson = true } = {}) {
  if (!entry || typeof entry !== 'object') return null
  let payload = entry.result ?? entry.output ?? entry.data
  if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
    // hcdiag HTTP runners may wrap response under { response, body, data, result }
    if ('body' in payload) payload = payload.body
    else if ('response' in payload && typeof payload.response === 'object') payload = payload.response
  }
  if (parseJson && typeof payload === 'string') {
    const parsed = safeParseJson(payload)
    if (parsed) return parsed
  }
  return payload
}

function extractFromHcdiagResults(resultsObj, artifacts, logEntries, depth = 0) {
  if (!resultsObj || typeof resultsObj !== 'object' || Array.isArray(resultsObj) || depth > 3) return
  for (const [key, entry] of Object.entries(resultsObj)) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue
    const lowerKey = key.toLowerCase()

    // hcdiag nests runners under product/section keys like "vault" or "host"
    const hasRunnerEnvelope = 'result' in entry || 'output' in entry || 'status' in entry || 'error' in entry
    if (!hasRunnerEnvelope) {
      extractFromHcdiagResults(entry, artifacts, logEntries, depth + 1)
      continue
    }

    const isLogRunner = lowerKey.includes('journal') || lowerKey.includes('log')
    const payload = unwrapHcdiagPayload(entry, { parseJson: !isLogRunner })
    if (typeof payload === 'string' && payload.trim().length > 0) {
      if (isLogRunner) {
        logEntries.push({ path: `hcdiag:${key}`, text: payload, size: payload.length })
      }
      continue
    }
    if (!payload || typeof payload !== 'object') continue

    if (lowerKey.includes('/sys/health') || lowerKey.includes('/sys/seal-status') || lowerKey.includes('vault status')) {
      if (!artifacts.server_status) artifacts.server_status = payload
    } else if (lowerKey.includes('/sys/replication/status')) {
      if (!artifacts.replication_status) artifacts.replication_status = payload
    } else if (lowerKey.includes('/sys/config/state/sanitized')) {
      if (!artifacts.config) artifacts.config = payload
    } else if (lowerKey.includes('/sys/host-info')) {
      if (!artifacts.host_info) artifacts.host_info = payload
    } else if (lowerKey.includes('/sys/metrics')) {
      if (!artifacts.metrics) artifacts.metrics = payload
    } else if (lowerKey.includes('autopilot')) {
      if (!artifacts.raft_autopilot) artifacts.raft_autopilot = payload
    } else if (lowerKey.includes('/sys/license')) {
      if (!artifacts.license) artifacts.license = payload
    }
  }
}

function extractMetricsStats(parsed) {
  const snapshots = Array.isArray(parsed) ? parsed : [parsed]
  let maxGoroutines = null
  let maxAllocBytes = null
  let maxSysBytes = null
  let minUnsealed = null
  let auditFailures = 0
  let snapshotCount = 0

  for (const rawSnap of snapshots) {
    const snap = unwrapData(rawSnap)
    if (!snap || typeof snap !== 'object') continue
    const gauges = Array.isArray(snap.Gauges) ? snap.Gauges : []
    const counters = Array.isArray(snap.Counters) ? snap.Counters : []
    const samples = Array.isArray(snap.Samples) ? snap.Samples : []
    if (gauges.length || counters.length || samples.length) snapshotCount++

    for (const g of gauges) {
      const name = String(g?.Name || '')
      const val = Number(g?.Value)
      if (!Number.isFinite(val)) continue
      if (name.endsWith('runtime.num_goroutines')) {
        maxGoroutines = maxGoroutines === null ? val : Math.max(maxGoroutines, val)
      } else if (name.endsWith('runtime.alloc_bytes')) {
        maxAllocBytes = maxAllocBytes === null ? val : Math.max(maxAllocBytes, val)
      } else if (name.endsWith('runtime.sys_bytes')) {
        maxSysBytes = maxSysBytes === null ? val : Math.max(maxSysBytes, val)
      } else if (name.endsWith('core.unsealed')) {
        minUnsealed = minUnsealed === null ? val : Math.min(minUnsealed, val)
      }
    }

    for (const c of counters) {
      const name = String(c?.Name || '')
      if (!name.includes('audit.log_request_failure') && !name.includes('audit.log_response_failure')) continue
      // Vault records 0 on success and 1 on failure; Sum holds actual failures while Count includes successes.
      const failures = Number(c?.Sum ?? c?.Value ?? 0)
      if (Number.isFinite(failures) && failures > 0) auditFailures += failures
    }
    for (const s of samples) {
      const name = String(s?.Name || '')
      if (!name.includes('audit.log_request_failure') && !name.includes('audit.log_response_failure')) continue
      const failures = Number(s?.Sum ?? 0)
      if (Number.isFinite(failures) && failures > 0) auditFailures += failures
    }
  }

  return { snapshotCount, maxGoroutines, maxAllocBytes, maxSysBytes, minUnsealed, auditFailures }
}

function extractLicenseExpiration(artifacts) {
  const candidates = []
  if (artifacts.license) {
    const lic = unwrapData(artifacts.license)
    const auto = lic?.autoloaded || lic?.stored || lic
    if (auto?.expiration_time) candidates.push(auto.expiration_time)
    if (auto?.termination_time) candidates.push(auto.termination_time)
  }
  const statuses = normalizeServerStatusList(artifacts.server_status)
  for (const s of statuses) {
    if (s.license?.expiration_time) candidates.push(s.license.expiration_time)
    if (s.license?.termination_time) candidates.push(s.license.termination_time)
  }
  for (const raw of candidates) {
    const ms = Date.parse(raw)
    if (Number.isFinite(ms)) return { raw, ms }
  }
  return null
}

function isLogEntryPath(path) {
  const lower = String(path || '').toLowerCase()
  const base = baseName(lower)
  return (
    lower.endsWith('.log') ||
    lower.endsWith('.out') ||
    lower.endsWith('.err') ||
    base === 'stdout' ||
    base === 'stderr' ||
    (lower.endsWith('.txt') && (base.includes('log') || base.includes('journal') || base.includes('vault')))
  )
}

/**
 * Inspect extracted entries from a `vault debug` or `hcdiag` bundle (or standalone JSON).
 * Returns structured summary, health findings, artifact list, and extracted log files.
 */
export function inspectBundle(entries = [], { name = 'bundle', files = [], nowMs = Date.now() } = {}) {
  const artifacts = {}
  const parsedArtifacts = []
  const logEntries = []

  for (const entry of entries) {
    const path = entry.path || ''
    const text = entry.text || ''
    if (!text.trim()) continue

    if (isLogEntryPath(path)) {
      logEntries.push({ path, text, size: entry.size ?? text.length, truncated: Boolean(entry.truncated) })
      continue
    }

    const parsed = safeParseJson(text)
    if (parsed) {
      const kind = classifyJsonArtifact(path, parsed)
      if (kind === 'hcdiag_results') {
        parsedArtifacts.push({ kind, path })
        extractFromHcdiagResults(parsed, artifacts, logEntries)
      } else if (kind) {
        if (!artifacts[kind]) artifacts[kind] = parsed
        parsedArtifacts.push({ kind, path })
      } else if (baseName(path).includes('log')) {
        logEntries.push({ path, text, size: entry.size ?? text.length, truncated: Boolean(entry.truncated) })
      }
    }
  }

  const bundleType = artifacts.manifest
    ? 'hcdiag'
    : artifacts.index
      ? 'vault debug'
      : parsedArtifacts.length > 0
        ? 'Vault diagnostic JSON'
        : 'archive'

  const findings = []
  const addFinding = ({ severity, subsystem, title, detail, command = null }) => {
    findings.push({ severity, subsystem, title, detail, command })
  }

  const summary = {
    bundleName: name,
    bundleType,
    vaultVersion: null,
    clusterName: null,
    clusterId: null,
    hostname: null,
    os: null,
    storageType: null,
    sealed: null,
    initialized: null,
    haEnabled: null,
    standby: null,
    performanceStandby: null,
    drMode: null,
    perfMode: null,
    fileCount: files.length || entries.length,
    artifactCount: parsedArtifacts.length,
    logFileCount: logEntries.length,
  }

  if (artifacts.index) {
    const idx = unwrapData(artifacts.index)
    if (idx?.vault_version) summary.vaultVersion = String(idx.vault_version)
  }
  if (artifacts.manifest) {
    const man = unwrapData(artifacts.manifest)
    if (man?.product_version && !summary.vaultVersion) summary.vaultVersion = String(man.product_version)
  }

  // 1. Server status checks
  const statusList = normalizeServerStatusList(artifacts.server_status)
  if (statusList.length > 0) {
    const latest = statusList[statusList.length - 1]
    if (latest.version) summary.vaultVersion = String(latest.version)
    if (latest.cluster_name) summary.clusterName = String(latest.cluster_name)
    if (latest.cluster_id) summary.clusterId = String(latest.cluster_id)
    if (typeof latest.sealed === 'boolean') summary.sealed = latest.sealed
    if (typeof latest.initialized === 'boolean') summary.initialized = latest.initialized
    if (typeof latest.ha_enabled === 'boolean') summary.haEnabled = latest.ha_enabled
    if (typeof latest.standby === 'boolean') summary.standby = latest.standby
    if (typeof latest.performance_standby === 'boolean') summary.performanceStandby = latest.performance_standby
    if (latest.replication_dr_mode) summary.drMode = String(latest.replication_dr_mode)
    if (latest.replication_performance_mode) summary.perfMode = String(latest.replication_performance_mode)

    const sealedStates = new Set(statusList.map((s) => s.sealed).filter((v) => typeof v === 'boolean'))
    if (latest.initialized === false) {
      addFinding({
        severity: 'critical',
        subsystem: 'seal',
        title: 'Vault node is uninitialized',
        detail: 'server_status reports initialized=false. This node has not been initialized or cannot reach its storage backend.',
        command: 'vault status',
      })
    } else if (latest.sealed === true) {
      addFinding({
        severity: 'critical',
        subsystem: 'seal',
        title: 'Vault node is sealed',
        detail: 'server_status reports sealed=true. Check auto-unseal KMS/HSM connectivity or manually unseal the node.',
        command: 'vault status',
      })
    } else if (sealedStates.size > 1) {
      addFinding({
        severity: 'critical',
        subsystem: 'seal',
        title: 'Seal state flapped during debug capture',
        detail: `Node transitioned between sealed and unsealed across ${statusList.length} server_status snapshots.`,
        command: 'vault status',
      })
    } else if (latest.sealed === false) {
      addFinding({
        severity: 'ok',
        subsystem: 'seal',
        title: 'Vault node is initialized and unsealed',
        detail: `Verified across ${statusList.length} status snapshot${statusList.length === 1 ? '' : 's'}.`,
      })
    }

    if (latest.ha_enabled === false) {
      addFinding({
        severity: 'info',
        subsystem: 'ha',
        title: 'Running in standalone (non-HA) mode',
        detail: 'ha_enabled is false. Single-node Vault has no automatic failover.',
      })
    } else if (latest.performance_standby === true) {
      addFinding({
        severity: 'info',
        subsystem: 'ha',
        title: 'Node is an Enterprise Performance Standby',
        detail: 'Serves read requests locally and forwards writes to the active node.',
      })
    } else if (latest.standby === true) {
      addFinding({
        severity: 'info',
        subsystem: 'ha',
        title: 'Node is an HA standby',
        detail: 'Requests are forwarded or redirected to the active node.',
      })
    }
  }

  // 2. Replication checks (DR & Performance)
  if (artifacts.replication_status) {
    const rawRep = Array.isArray(artifacts.replication_status)
      ? artifacts.replication_status[artifacts.replication_status.length - 1]
      : artifacts.replication_status
    const rep = unwrapData(rawRep)
    for (const [kind, label] of [['dr', 'DR replication'], ['performance', 'Performance replication']]) {
      const section = rep?.[kind]
      if (!section || typeof section !== 'object') continue
      const mode = String(section.mode || 'disabled')
      if (kind === 'dr') summary.drMode = mode
      if (kind === 'performance') summary.perfMode = mode
      if (mode === 'disabled' || mode === 'unknown') continue

      if (mode === 'secondary') {
        const connState = section.connection_state || section.state
        if (section.connection_state && section.connection_state !== 'ready') {
          addFinding({
            severity: 'critical',
            subsystem: 'replication',
            title: `${label} secondary disconnected (${section.connection_state})`,
            detail: `Primary cluster address: ${section.primary_cluster_addr || 'unknown'}. Check cluster port 8201 reachability and secondary token validity.`,
            command: 'vault read sys/replication/status',
          })
        } else if (section.state && section.state !== 'stream-wals') {
          addFinding({
            severity: 'warning',
            subsystem: 'replication',
            title: `${label} secondary is not streaming WALs (${section.state})`,
            detail: `Current replication state is "${section.state}". If stuck in merkle-diff/merkle-sync, inspect network throughput and primary WAL retention.`,
            command: 'vault read sys/replication/status',
          })
        } else {
          addFinding({
            severity: 'ok',
            subsystem: 'replication',
            title: `${label} secondary healthy (${connState || 'streaming'})`,
            detail: `last_wal=${section.last_wal ?? 'n/a'}, last_remote_wal=${section.last_remote_wal ?? 'n/a'}.`,
          })
        }

        const localWal = Number(section.last_wal)
        const remoteWal = Number(section.last_remote_wal)
        if (Number.isFinite(localWal) && Number.isFinite(remoteWal) && remoteWal - localWal > 500) {
          const lag = remoteWal - localWal
          addFinding({
            severity: lag > 5000 ? 'critical' : 'warning',
            subsystem: 'replication',
            title: `${label} secondary WAL lag (${lag.toLocaleString()} WALs behind)`,
            detail: `Secondary last_wal (${localWal.toLocaleString()}) lags primary last_remote_wal (${remoteWal.toLocaleString()}).`,
            command: 'vault read sys/replication/status',
          })
        }
      } else if (mode === 'primary') {
        const secondaries = Array.isArray(section.secondaries) ? section.secondaries : []
        const disconnected = secondaries.filter(
          (s) => s && s.connection_status && s.connection_status !== 'connected',
        )
        if (disconnected.length > 0) {
          const names = disconnected.map((s) => s.node_id || s.api_address || 'secondary').join(', ')
          addFinding({
            severity: 'warning',
            subsystem: 'replication',
            title: `${label} primary has ${disconnected.length} disconnected secondar${disconnected.length === 1 ? 'y' : 'ies'}`,
            detail: `Affected: ${names}. Verify network connectivity on cluster_addr and secondary health.`,
            command: 'vault read sys/replication/status',
          })
        } else {
          addFinding({
            severity: 'ok',
            subsystem: 'replication',
            title: `${label} primary healthy`,
            detail: `${secondaries.length} connected secondar${secondaries.length === 1 ? 'y' : 'ies'}, last_wal=${section.last_wal ?? 'n/a'}.`,
          })
        }
      }
    }
  }

  // 3. Raft Autopilot checks
  if (artifacts.raft_autopilot) {
    const ap = unwrapData(artifacts.raft_autopilot)
    if (ap) {
      const voters = Array.isArray(ap.voters) ? ap.voters : []
      if (ap.healthy === false) {
        addFinding({
          severity: 'critical',
          subsystem: 'raft',
          title: 'Raft Autopilot reports unhealthy cluster',
          detail: `Leader: ${ap.leader || 'none'}. Failure tolerance: ${ap.failure_tolerance ?? 'unknown'}.`,
          command: 'vault operator raft autopilot state',
        })
      }
      if (typeof ap.failure_tolerance === 'number' && ap.failure_tolerance === 0 && voters.length >= 2) {
        addFinding({
          severity: 'warning',
          subsystem: 'raft',
          title: 'Raft failure tolerance is 0',
          detail: `Losing a single voter out of ${voters.length} will cause quorum loss.`,
          command: 'vault operator raft list-peers',
        })
      }
      if (voters.length >= 2 && voters.length % 2 === 0) {
        addFinding({
          severity: 'warning',
          subsystem: 'raft',
          title: `Even number of Raft voters (${voters.length})`,
          detail: 'HashiCorp recommends an odd voter count (3 or 5) for optimal quorum fault tolerance.',
          command: 'vault operator raft list-peers',
        })
      }
      if (ap.servers && typeof ap.servers === 'object') {
        const unhealthyPeers = Object.values(ap.servers).filter((s) => s && s.healthy === false)
        if (unhealthyPeers.length > 0) {
          const ids = unhealthyPeers.map((s) => s.id || s.name || s.address || 'peer').join(', ')
          addFinding({
            severity: 'warning',
            subsystem: 'raft',
            title: `${unhealthyPeers.length} unhealthy Raft peer${unhealthyPeers.length === 1 ? '' : 's'}`,
            detail: `Unhealthy peers: ${ids}.`,
            command: 'vault operator raft autopilot state',
          })
        }
      }
    }
  }

  // 4. Enterprise License checks
  const licExp = extractLicenseExpiration(artifacts)
  if (licExp) {
    const daysLeft = Math.floor((licExp.ms - nowMs) / (24 * 60 * 60 * 1000))
    if (daysLeft < 0) {
      addFinding({
        severity: 'critical',
        subsystem: 'enterprise',
        title: 'Vault Enterprise license has expired',
        detail: `Expired on ${licExp.raw} (${Math.abs(daysLeft)} day${Math.abs(daysLeft) === 1 ? '' : 's'} ago). Vault will seal once the grace period ends.`,
        command: 'vault read sys/license/status',
      })
    } else if (daysLeft <= 30) {
      addFinding({
        severity: 'warning',
        subsystem: 'enterprise',
        title: `Vault Enterprise license expires in ${daysLeft} day${daysLeft === 1 ? '' : 's'}`,
        detail: `Expiration timestamp: ${licExp.raw}. Renew and apply the updated license before expiration.`,
        command: 'vault read sys/license/status',
      })
    } else {
      addFinding({
        severity: 'ok',
        subsystem: 'enterprise',
        title: `Enterprise license valid (${daysLeft} days remaining)`,
        detail: `Expires ${licExp.raw}.`,
      })
    }
  }

  // 5. Sanitized Config checks
  if (artifacts.config) {
    const latestCfg = Array.isArray(artifacts.config)
      ? artifacts.config[artifacts.config.length - 1]
      : artifacts.config
    const rawCfg = unwrapData(latestCfg)
    const cfg =
      rawCfg?.config && typeof rawCfg.config === 'object'
        ? rawCfg.config
        : rawCfg?.sanitized && typeof rawCfg.sanitized === 'object'
          ? rawCfg.sanitized
          : rawCfg
    if (cfg && typeof cfg === 'object') {
      const storageType = cfg.storage?.type || (typeof cfg.storage === 'string' ? cfg.storage : null)
      if (storageType) summary.storageType = String(storageType)

      if (storageType === 'file') {
        addFinding({
          severity: 'warning',
          subsystem: 'storage',
          title: 'File storage backend configured',
          detail: 'File storage does not support High Availability and is not recommended for production.',
        })
      }

      const listeners = Array.isArray(cfg.listeners)
        ? cfg.listeners
        : Array.isArray(cfg.listener)
          ? cfg.listener
          : cfg.listener && typeof cfg.listener === 'object'
            ? [cfg.listener]
            : []
      const tlsDisabled = listeners.some((l) => {
        const c = l?.config || l
        return c?.tls_disable === true || c?.tls_disable === 'true' || c?.tls_disable === 1
      })
      if (tlsDisabled) {
        addFinding({
          severity: 'warning',
          subsystem: 'tls',
          title: 'Listener has TLS disabled (tls_disable = true)',
          detail: 'Unencrypted Vault API traffic exposes tokens and secrets in transit. Enable TLS in production.',
        })
      }

      if (cfg.raw_storage_endpoint === true) {
        addFinding({
          severity: 'warning',
          subsystem: 'storage',
          title: 'raw_storage_endpoint is enabled',
          detail: 'Allows direct reads/writes to raw storage barriers. Disable unless actively performing emergency recovery.',
        })
      }

      if (storageType === 'raft' && cfg.disable_mlock === false) {
        addFinding({
          severity: 'info',
          subsystem: 'raft',
          title: 'mlock is enabled with Integrated Storage (Raft)',
          detail: 'HashiCorp recommends setting disable_mlock = true when using Raft Integrated Storage (BoltDB mmap).',
        })
      }
    }
  }

  // 6. Host Info checks (RAM / Disk)
  let hostTotalMem = null
  if (artifacts.host_info) {
    const rawHost = Array.isArray(artifacts.host_info)
      ? artifacts.host_info[artifacts.host_info.length - 1]
      : artifacts.host_info
    const hi = unwrapData(rawHost)
    if (hi?.host) {
      if (hi.host.hostname) summary.hostname = String(hi.host.hostname)
      if (hi.host.platform || hi.host.os) {
        summary.os = [hi.host.platform || hi.host.os, hi.host.platformVersion].filter(Boolean).join(' ')
      }
    }
    if (hi?.memory) {
      hostTotalMem = Number(hi.memory.total) || null
      const usedPct = Number(hi.memory.usedPercent)
      if (Number.isFinite(usedPct)) {
        if (usedPct >= 90) {
          addFinding({
            severity: 'critical',
            subsystem: 'core',
            title: `Host memory critically high (${usedPct.toFixed(1)}% used)`,
            detail: `Available: ${formatBytes(hi.memory.available ?? 0)} of ${formatBytes(hi.memory.total ?? 0)}. Risk of OOM-killer terminating Vault.`,
          })
        } else if (usedPct >= 80) {
          addFinding({
            severity: 'warning',
            subsystem: 'core',
            title: `Host memory usage elevated (${usedPct.toFixed(1)}% used)`,
            detail: `Available: ${formatBytes(hi.memory.available ?? 0)} of ${formatBytes(hi.memory.total ?? 0)}.`,
          })
        }
      }
    }
    if (Array.isArray(hi?.disk)) {
      for (const d of hi.disk) {
        const mp = String(d?.path || '')
        if (!mp || mp.startsWith('/snap') || mp.startsWith('/boot')) continue
        const pct = Number(d?.usedPercent)
        if (!Number.isFinite(pct)) continue
        if (pct >= 90) {
          addFinding({
            severity: 'critical',
            subsystem: 'storage',
            title: `Disk nearly full on ${mp} (${pct.toFixed(1)}% used)`,
            detail: `Free space: ${formatBytes(d.free ?? 0)} of ${formatBytes(d.total ?? 0)}. Full disks stall Raft/audit writes and can seal Vault.`,
          })
        } else if (pct >= 85) {
          addFinding({
            severity: 'warning',
            subsystem: 'storage',
            title: `Disk usage high on ${mp} (${pct.toFixed(1)}% used)`,
            detail: `Free space: ${formatBytes(d.free ?? 0)} of ${formatBytes(d.total ?? 0)}.`,
          })
        }
      }
    }
  }

  // 7. Runtime Metrics checks
  let metricsStats = null
  if (artifacts.metrics) {
    metricsStats = extractMetricsStats(artifacts.metrics)
    if (metricsStats.minUnsealed === 0 && summary.sealed !== true) {
      addFinding({
        severity: 'critical',
        subsystem: 'seal',
        title: 'Metrics recorded sealed state (vault.core.unsealed = 0)',
        detail: 'At least one metrics snapshot captured Vault in a sealed state.',
        command: 'vault status',
      })
    }
    if (metricsStats.auditFailures > 0) {
      addFinding({
        severity: 'critical',
        subsystem: 'audit',
        title: `Audit log write failures detected (${metricsStats.auditFailures.toLocaleString()})`,
        detail: 'Vault blocks requests if no enabled audit device can persist logs. Check audit disk space, permissions, or syslog target.',
        command: 'vault audit list -detailed',
      })
    }
    if (metricsStats.maxGoroutines !== null) {
      if (metricsStats.maxGoroutines >= 10_000) {
        addFinding({
          severity: 'critical',
          subsystem: 'core',
          title: `Very high goroutine count (${metricsStats.maxGoroutines.toLocaleString()})`,
          detail: 'Indicates blocked backend/storage calls, lease expiration backlog, or request pile-up. Inspect goroutine profiles.',
        })
      } else if (metricsStats.maxGoroutines >= 3_000) {
        addFinding({
          severity: 'warning',
          subsystem: 'core',
          title: `Elevated goroutine count (${metricsStats.maxGoroutines.toLocaleString()})`,
          detail: 'Monitor for slow storage/KMS calls or lease revocation spikes.',
        })
      }
    }
    if (metricsStats.maxAllocBytes !== null) {
      const overHostRatio = hostTotalMem && metricsStats.maxAllocBytes / hostTotalMem > 0.75
      if (overHostRatio || metricsStats.maxAllocBytes >= 8 * 1024 * 1024 * 1024) {
        addFinding({
          severity: 'warning',
          subsystem: 'core',
          title: `High Vault heap allocation (${formatBytes(metricsStats.maxAllocBytes)})`,
          detail: `Peak runtime.alloc_bytes reached ${formatBytes(metricsStats.maxAllocBytes)}${metricsStats.maxSysBytes ? ` (sys: ${formatBytes(metricsStats.maxSysBytes)})` : ''}.`,
        })
      }
    }
  }

  findings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9))

  // Sort extracted log entries so the largest / most relevant Vault log comes first
  logEntries.sort((a, b) => b.size - a.size)

  const counts = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    warning: findings.filter((f) => f.severity === 'warning').length,
    info: findings.filter((f) => f.severity === 'info').length,
    ok: findings.filter((f) => f.severity === 'ok').length,
  }

  return {
    summary,
    findings,
    counts,
    artifacts: parsedArtifacts,
    metricsStats,
    logEntries,
    files: files.length > 0 ? files : entries.map((e) => ({ path: e.path, size: e.size ?? (e.text?.length || 0) })),
  }
}

/**
 * Check if a standalone uploaded .json file is a Vault diagnostic artifact
 * (server_status.json, replication_status.json, config.json, host_info.json, metrics.json, etc.)
 * rather than a Vault JSON server log.
 */
export function tryInspectStandaloneJson(name, text, options = {}) {
  const parsed = safeParseJson(text)
  if (!parsed) return null
  const kind = classifyJsonArtifact(name, parsed)
  if (!kind) return null
  return inspectBundle([{ path: name, text, size: text.length }], {
    name,
    files: [{ path: name, size: text.length }],
    ...options,
  })
}

/**
 * Sample `vault debug` entries so users can try the Bundle Inspector in one click.
 */
export function buildSampleDebugBundle() {
  const sampleEntries = [
    {
      path: 'vault-debug-2026-12-04T09-00-00Z/index.json',
      text: JSON.stringify({
        version: 1,
        vault_version: '1.18.2+ent',
        duration_seconds: 120,
        interval_seconds: 30,
        targets: ['config', 'host', 'metrics', 'replication-status', 'server-status'],
      }),
    },
    {
      path: 'vault-debug-2026-12-04T09-00-00Z/server_status.json',
      text: JSON.stringify([
        {
          timestamp: '2026-12-04T09:00:00Z',
          initialized: true,
          sealed: false,
          standby: false,
          performance_standby: false,
          ha_enabled: true,
          version: '1.18.2+ent',
          cluster_name: 'vault-prod-us-east',
          cluster_id: 'c8c4a120-0000-0000-0000-112233445566',
          replication_dr_mode: 'secondary',
          replication_performance_mode: 'primary',
        },
      ]),
    },
    {
      path: 'vault-debug-2026-12-04T09-00-00Z/replication_status.json',
      text: JSON.stringify({
        data: {
          dr: {
            mode: 'secondary',
            connection_state: 'transient_failure',
            state: 'merkle-diff',
            primary_cluster_addr: 'https://10.0.1.10:8201',
            last_wal: 14200,
            last_remote_wal: 21500,
          },
          performance: {
            mode: 'primary',
            last_wal: 98420,
            secondaries: [{ node_id: 'perf-west-1', connection_status: 'connected' }],
          },
        },
      }),
    },
    {
      path: 'vault-debug-2026-12-04T09-00-00Z/config.json',
      text: JSON.stringify({
        sanitized: {
          storage: { type: 'raft' },
          disable_mlock: false,
          listeners: [{ type: 'tcp', config: { address: '0.0.0.0:8200', tls_disable: false } }],
        },
      }),
    },
    {
      path: 'vault-debug-2026-12-04T09-00-00Z/host_info.json',
      text: JSON.stringify({
        host: { hostname: 'vault-prod-01', os: 'linux', platform: 'ubuntu', platformVersion: '22.04' },
        memory: { total: 16 * 1024 ** 3, available: 2.1 * 1024 ** 3, usedPercent: 86.9 },
        disk: [{ path: '/opt/vault/data', total: 200 * 1024 ** 3, free: 14 * 1024 ** 3, usedPercent: 93.0 }],
      }),
    },
    {
      path: 'vault-debug-2026-12-04T09-00-00Z/metrics.json',
      text: JSON.stringify([
        {
          Gauges: [
            { Name: 'vault.runtime.num_goroutines', Value: 4820 },
            { Name: 'vault.runtime.alloc_bytes', Value: 3.2 * 1024 ** 3 },
            { Name: 'vault.core.unsealed', Value: 1 },
          ],
          Counters: [
            { Name: 'vault.audit.log_request_failure', Count: 150, Sum: 2 },
          ],
        },
      ]),
    },
    {
      path: 'vault-debug-2026-12-04T09-00-00Z/vault.log',
      text: [
        '2026-12-04T08:58:12.000Z [WARN]  storage.raft: heartbeat timeout reached, starting election: last-leader-addr=10.0.1.12:8201 last-leader-id=vault-prod-02',
        '2026-12-04T08:59:01.210Z [ERROR] core: failed to audit request: error="1 error occurred:\\n\\t* write /var/log/vault_audit.log: no space left on device"',
        '2026-12-04T08:59:45.500Z [ERROR] replication.dr.secondary: failed to connect to primary: error="rpc error: code = Unavailable desc = connection error"',
      ].join('\n'),
    },
  ]

  return inspectBundle(sampleEntries, {
    name: 'sample-vault-debug-2026-12-04.tar.gz',
    files: sampleEntries.map((e) => ({ path: e.path, size: e.text.length })),
  })
}
