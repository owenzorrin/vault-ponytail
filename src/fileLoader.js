export const MAX_TEXT_BYTES = 10 * 1024 * 1024 // 10 MB decompressed text cap
export const ACCEPTED_EXTENSIONS = ['.log', '.txt', '.json', '.out', '.err', '.gz']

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
