import { hasValidTarHeader, MAX_TAR_BYTES, parseTar } from './tarReader.js'

export const MAX_TEXT_BYTES = 10 * 1024 * 1024 // 10 MB decompressed text cap
export const ACCEPTED_EXTENSIONS = ['.log', '.txt', '.json', '.out', '.err', '.gz', '.tgz', '.tar']

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

function isGzipBytes(bytes) {
  return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b
}

async function readStreamWithLimit(stream, maxBytes) {
  const reader = stream.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: false })
  const chunks = []
  let totalBytes = 0
  let truncated = false

  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      if (!value || value.byteLength === 0) continue

      const remaining = maxBytes - totalBytes
      if (value.byteLength > remaining) {
        chunks.push(decoder.decode(value.subarray(0, remaining), { stream: false }))
        totalBytes += remaining
        truncated = true
        await reader.cancel().catch(() => {})
        break
      }

      chunks.push(decoder.decode(value, { stream: true }))
      totalBytes += value.byteLength
    }
    if (!truncated) {
      chunks.push(decoder.decode())
    }
  } finally {
    reader.releaseLock()
  }

  let text = chunks.join('')
  // If truncated mid-line, drop the trailing partial line so pattern matching stays clean
  if (truncated) {
    const lastNewline = text.lastIndexOf('\n')
    if (lastNewline > 0) text = text.slice(0, lastNewline)
  }

  return { text, bytesRead: totalBytes, truncated }
}

/**
 * Load a plain-text or gzip-compressed log file entirely in the browser.
 * Caps decompressed output at maxBytes to keep analysis fast and prevent memory spikes.
 */
export async function readLogFile(file, { maxBytes = MAX_TEXT_BYTES } = {}) {
  if (!file) throw new Error('No file provided')

  const name = file.name || 'uploaded.log'
  const size = typeof file.size === 'number' ? file.size : 0
  const headerBuf = await file.slice(0, 2).arrayBuffer()
  const gzip = isGzipBytes(new Uint8Array(headerBuf)) || name.toLowerCase().endsWith('.gz')

  if (gzip) {
    if (typeof DecompressionStream === 'undefined') {
      throw new Error('This browser does not support in-browser .gz decompression. Decompress the file locally and upload the .log file.')
    }
    const stream = file.stream().pipeThrough(new DecompressionStream('gzip'))
    const { text, bytesRead, truncated } = await readStreamWithLimit(stream, maxBytes)
    return { name, size, bytesRead, text, gzip: true, truncated }
  }

  const truncated = size > maxBytes
  let text = await file.slice(0, maxBytes).text()
  if (truncated) {
    const lastNewline = text.lastIndexOf('\n')
    if (lastNewline > 0) text = text.slice(0, lastNewline)
  }

  return {
    name,
    size,
    bytesRead: Math.min(size, maxBytes),
    text,
    gzip: false,
    truncated,
  }
}

function concatChunks(chunks, totalLength) {
  const out = new Uint8Array(totalLength)
  let pos = 0
  for (const chunk of chunks) {
    out.set(chunk, pos)
    pos += chunk.byteLength
  }
  return out
}

async function readBinaryStream(stream, { maxLogBytes, maxTarBytes }) {
  const reader = stream.getReader()
  const chunks = []
  let totalBytes = 0
  let truncated = false
  let isTar = null
  let limit = maxTarBytes

  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      if (!value || value.byteLength === 0) continue

      // Once we have >= 512 bytes, decide whether this is a tar archive or plain text
      if (isTar === null && totalBytes + value.byteLength >= 512) {
        const probe = new Uint8Array(512)
        let pos = 0
        for (const c of chunks) {
          const take = Math.min(c.byteLength, 512 - pos)
          probe.set(c.subarray(0, take), pos)
          pos += take
        }
        const need = 512 - pos
        if (need > 0) probe.set(value.subarray(0, need), pos)
        isTar = hasValidTarHeader(probe, 0)
        limit = isTar ? maxTarBytes : maxLogBytes
      }

      const remaining = limit - totalBytes
      if (value.byteLength > remaining) {
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining))
          totalBytes += remaining
        }
        truncated = true
        await reader.cancel().catch(() => {})
        break
      }

      chunks.push(value)
      totalBytes += value.byteLength
    }
  } finally {
    reader.releaseLock()
  }

  return {
    bytes: concatChunks(chunks, totalBytes),
    bytesRead: totalBytes,
    isTar: Boolean(isTar),
    truncated,
  }
}

async function unpackNestedArchives(parsed, { maxLogBytes, maxTarBytes }) {
  const entries = [...parsed.entries]
  const files = [...parsed.files]
  let truncated = false

  for (const nested of parsed.nestedArchives || []) {
    try {
      let innerBytes = nested.bytes
      if (isGzipBytes(innerBytes) || nested.path.toLowerCase().endsWith('.gz') || nested.path.toLowerCase().endsWith('.tgz')) {
        if (typeof DecompressionStream === 'undefined') continue
        const stream = new Blob([innerBytes]).stream().pipeThrough(new DecompressionStream('gzip'))
        const res = await readBinaryStream(stream, { maxLogBytes, maxTarBytes })
        if (!res.isTar) continue
        innerBytes = res.bytes
        if (res.truncated) truncated = true
      } else if (!hasValidTarHeader(innerBytes, 0)) {
        continue
      }

      const inner = parseTar(innerBytes, { maxTextBytes: maxLogBytes })
      const prefix = nested.path.replace(/\.(?:tar\.gz|tgz|tar)$/i, '')
      for (const e of inner.entries) {
        entries.push({ ...e, path: `${prefix}/${e.path}` })
      }
      for (const f of inner.files) {
        files.push({ ...f, path: `${prefix}/${f.path}` })
      }
    } catch {
      /* ignore corrupt nested archive and keep outer bundle entries */
    }
  }

  return { entries, files, truncated }
}

/**
 * Load an uploaded log file OR a `vault debug` / `hcdiag` bundle (.tar.gz, .tgz, .tar).
 * Automatically detects tar archives by header checksum so `.log.gz` and `.tar.gz` both work seamlessly.
 */
export async function readUploadedFile(
  file,
  { maxLogBytes = MAX_TEXT_BYTES, maxTarBytes = MAX_TAR_BYTES } = {},
) {
  if (!file) throw new Error('No file provided')

  const name = file.name || 'uploaded.log'
  const lower = name.toLowerCase()
  const size = typeof file.size === 'number' ? file.size : 0
  const headerBuf = await file.slice(0, 512).arrayBuffer()
  const headerBytes = new Uint8Array(headerBuf)
  const gzip = isGzipBytes(headerBytes) || lower.endsWith('.gz') || lower.endsWith('.tgz')

  if (gzip) {
    if (typeof DecompressionStream === 'undefined') {
      throw new Error('This browser does not support in-browser .gz decompression. Decompress the file locally and upload the extracted files.')
    }
    const stream = file.stream().pipeThrough(new DecompressionStream('gzip'))
    const { bytes, bytesRead, isTar, truncated } = await readBinaryStream(stream, { maxLogBytes, maxTarBytes })

    if (isTar) {
      const parsed = parseTar(bytes, { maxTextBytes: maxLogBytes })
      const unpacked = await unpackNestedArchives(parsed, { maxLogBytes, maxTarBytes })
      return {
        kind: 'bundle',
        name,
        size,
        bytesRead,
        gzip: true,
        truncated: truncated || unpacked.truncated,
        entries: unpacked.entries,
        files: unpacked.files,
      }
    }

    let text = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
    if (truncated) {
      const lastNewline = text.lastIndexOf('\n')
      if (lastNewline > 0) text = text.slice(0, lastNewline)
    }
    return { kind: 'log', name, size, bytesRead, text, gzip: true, truncated }
  }

  if (hasValidTarHeader(headerBytes, 0)) {
    const truncated = size > maxTarBytes
    const buf = new Uint8Array(await file.slice(0, maxTarBytes).arrayBuffer())
    const parsed = parseTar(buf, { maxTextBytes: maxLogBytes })
    const unpacked = await unpackNestedArchives(parsed, { maxLogBytes, maxTarBytes })
    return {
      kind: 'bundle',
      name,
      size,
      bytesRead: buf.byteLength,
      gzip: false,
      truncated: truncated || unpacked.truncated,
      entries: unpacked.entries,
      files: unpacked.files,
    }
  }

  const loaded = await readLogFile(file, { maxBytes: maxLogBytes })
  return { kind: 'log', ...loaded }
}
