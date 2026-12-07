/**
 * Minimal, zero-dependency POSIX/GNU/PAX tar parser for client-side
 * `vault debug` and `hcdiag` bundle inspection.
 */

export const MAX_TAR_BYTES = 50 * 1024 * 1024 // 50 MB decompressed archive cap
export const MAX_TEXT_ENTRY_BYTES = 10 * 1024 * 1024 // 10 MB per extracted text entry

const BLOCK_SIZE = 512
const decoder = new TextDecoder('utf-8', { fatal: false })

function readString(bytes, offset, length) {
  let end = offset
  const max = offset + length
  while (end < max && bytes[end] !== 0) end++
  return decoder.decode(bytes.subarray(offset, end))
}

function readOctal(bytes, offset, length) {
  // Handle GNU base-256 (high bit set on first byte)
  if (bytes[offset] & 0x80) {
    let val = 0
    for (let i = 1; i < length; i++) {
      val = val * 256 + bytes[offset + i]
    }
    return val
  }
  const str = readString(bytes, offset, length).trim()
  if (!str) return 0
  const parsed = parseInt(str, 8)
  return Number.isFinite(parsed) ? parsed : 0
}

function isZeroBlock(bytes, offset) {
  for (let i = 0; i < BLOCK_SIZE; i++) {
    if (bytes[offset + i] !== 0) return false
  }
  return true
}

export function hasValidTarHeader(bytes, offset = 0) {
  if (!bytes || bytes.length < offset + BLOCK_SIZE) return false
  if (isZeroBlock(bytes, offset)) return false

  const stored = readOctal(bytes, offset + 148, 8)
  if (!stored) return false

  let unsignedSum = 0
  let signedSum = 0
  for (let i = 0; i < BLOCK_SIZE; i++) {
    const b = i >= 148 && i < 156 ? 32 : bytes[offset + i]
    unsignedSum += b
    signedSum += b > 127 ? b - 256 : b
  }
  return stored === unsignedSum || stored === signedSum
}

function parsePaxHeader(bytes) {
  const text = decoder.decode(bytes)
  const fields = {}
  let pos = 0
  while (pos < text.length) {
    const space = text.indexOf(' ', pos)
    if (space < 0) break
    const len = parseInt(text.slice(pos, space), 10)
    if (!Number.isFinite(len) || len <= 0) break
    const record = text.slice(space + 1, pos + len).replace(/\n$/, '')
    const eq = record.indexOf('=')
    if (eq > 0) {
      fields[record.slice(0, eq)] = record.slice(eq + 1)
    }
    pos += len
  }
  return fields
}

function normalizeTarPath(raw) {
  return String(raw || '')
    .replace(/\\/g, '/')
    .replace(/^(\.\/)+/, '')
    .replace(/^\/+/, '')
}

function isNestedArchivePath(path) {
  const lower = path.toLowerCase()
  return lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || lower.endsWith('.tar')
}

function isUsefulTextEntry(path) {
  const lower = path.toLowerCase()
  if (
    isNestedArchivePath(lower) ||
    lower.endsWith('.gz') ||
    lower.endsWith('.zip') ||
    lower.endsWith('.prof')
  ) {
    return false
  }
  const base = lower.split('/').pop() || ''
  if (
    lower.endsWith('.json') ||
    lower.endsWith('.log') ||
    lower.endsWith('.txt') ||
    lower.endsWith('.out') ||
    lower.endsWith('.err') ||
    lower.endsWith('.hcl') ||
    lower.endsWith('.yaml') ||
    lower.endsWith('.yml')
  ) {
    return true
  }
  // Common hcdiag / vault debug filenames without extensions
  if (base === 'stdout' || base === 'stderr' || base === 'vault' || base.includes('log')) {
    return true
  }
  return false
}

/**
 * Parse a tar byte buffer into extracted text entries + a catalog of all files.
 * Binary files (e.g. Go pprof profiles) are listed in `files` without decoding text.
 */
export function parseTar(bytes, { maxTextBytes = MAX_TEXT_ENTRY_BYTES } = {}) {
  if (!hasValidTarHeader(bytes, 0)) {
    throw new Error('Not a valid tar archive')
  }

  const entries = []
  const files = []
  const nestedArchives = []
  let offset = 0
  let paxNext = null
  let gnuLongName = null

  while (offset + BLOCK_SIZE <= bytes.length) {
    if (isZeroBlock(bytes, offset)) break
    if (!hasValidTarHeader(bytes, offset)) break

    const nameField = readString(bytes, offset, 100)
    const sizeField = readOctal(bytes, offset + 124, 12)
    const typeFlag = bytes[offset + 156]
    const prefix = readString(bytes, offset + 345, 155)

    const size = paxNext?.size !== undefined ? Number(paxNext.size) : sizeField
    if (!Number.isFinite(size) || size < 0 || size > Number.MAX_SAFE_INTEGER - BLOCK_SIZE * 2) break
    const dataStart = offset + BLOCK_SIZE
    const dataEnd = Math.min(bytes.length, dataStart + size)
    const paddedSize = Math.ceil(size / BLOCK_SIZE) * BLOCK_SIZE
    const nextOffset = dataStart + paddedSize
    if (nextOffset <= offset) break

    // PAX extended header for next entry
    if (typeFlag === 120 /* 'x' */) {
      paxNext = parsePaxHeader(bytes.subarray(dataStart, dataEnd))
      offset = nextOffset
      continue
    }
    // PAX global header ('g') — skip
    if (typeFlag === 103 /* 'g' */) {
      offset = nextOffset
      continue
    }
    // GNU long filename ('L')
    if (typeFlag === 76 /* 'L' */) {
      gnuLongName = readString(bytes, dataStart, dataEnd - dataStart)
      offset = nextOffset
      continue
    }

    let rawPath = gnuLongName || paxNext?.path || (prefix ? `${prefix}/${nameField}` : nameField)
    paxNext = null
    gnuLongName = null

    const path = normalizeTarPath(rawPath)
    const isRegularFile = typeFlag === 0 || typeFlag === 48 /* '0' */

    if (isRegularFile && path) {
      files.push({ path, size })
      if (isNestedArchivePath(path) && dataEnd > dataStart) {
        nestedArchives.push({ path, bytes: bytes.subarray(dataStart, dataEnd) })
      } else if (isUsefulTextEntry(path)) {
        const available = dataEnd - dataStart
        const truncated = size > maxTextBytes || available < size
        const sliceEnd = Math.min(dataEnd, dataStart + maxTextBytes)
        let text = decoder.decode(bytes.subarray(dataStart, sliceEnd))
        if (truncated && size > maxTextBytes) {
          const lastNl = text.lastIndexOf('\n')
          if (lastNl > 0) text = text.slice(0, lastNl)
        }
        entries.push({ path, size, text, truncated })
      }
    }

    offset = nextOffset
  }

  return { entries, files, nestedArchives }
}
