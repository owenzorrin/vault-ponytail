// Client-side redaction for Vault logs before pasting into tickets (Jira, Zendesk, Slack).
// Runs in a fixed order from most-specific (PEM keys, JWTs, Vault tokens, ARNs) to generic (IPs, emails).

const RULES = [
  {
    key: 'private_key',
    label: 'private key',
    // Match full PEM block up to END marker, or truncated PEM header + following base64/PEM header lines only
    // so a diagnostic message quoting "-----BEGIN PRIVATE KEY-----" never erases subsequent log lines.
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|(?:\r?\n[ \t]*(?:(?:\x1b\[[0-9;]*m)*[A-Za-z0-9+/=]{16,}(?:\x1b\[[0-9;]*m)*[ \t]*(?=\r?$)|(?:Proc-Type|DEK-Info):[^\r\n]*))*)/gm,
    replace: () => '[REDACTED_PRIVATE_KEY]',
  },
  {
    key: 'jwt',
    label: 'JWT',
    re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*\b/g,
    replace: () => '[REDACTED_JWT]',
  },
  {
    key: 'vault_token',
    label: 'Vault token',
    re: /\b(?:hv[sbr]\.[A-Za-z0-9._-]{12,}|[sbr]\.[A-Za-z0-9]{20,})\b/g,
    replace: () => '[REDACTED_VAULT_TOKEN]',
  },
  {
    key: 'auth_header',
    label: 'auth header',
    re: /(["']?X-Vault-Token["']?[ \t]*:[ \t]*)(?:("(?!\[REDACTED_)(?:\\.|[^"\\\r\n])+")|('(?!\[REDACTED_)(?:\\.|[^'\\\r\n])+')|(?!\[REDACTED_|["'])([^\s"',}\]]+))/gi,
    replace: (_, prefix, dq, sq) => {
      if (dq) return `${prefix}"[REDACTED_VAULT_TOKEN]"`
      if (sq) return `${prefix}'[REDACTED_VAULT_TOKEN]'`
      return `${prefix}[REDACTED_VAULT_TOKEN]`
    },
  },
  {
    key: 'auth_header',
    label: 'auth header',
    re: /(["']?Authorization["']?[ \t]*:[ \t]*["']?(?:Bearer|Basic)[ \t]+)(?!\[REDACTED_)([^\s"',}\]]+)/gi,
    replace: (_, prefix) => `${prefix}[REDACTED_AUTH]`,
  },
  {
    key: 'aws_key',
    label: 'AWS key',
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replace: () => '[REDACTED_AWS_KEY]',
  },
  {
    key: 'aws_arn',
    label: 'AWS ARN',
    re: /\barn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s"',)]+/gi,
    replace: () => '[REDACTED_ARN]',
  },
  {
    key: 'secret_kv',
    label: 'secret field',
    re: /(["']?\b(?:VAULT_TOKEN|client_token|secret_id|client_secret|password|passwd|api_key|access_key|private_key)\b["']?[ \t]*[:=][ \t]*)(?:("(?!\[REDACTED_)(?:\\.|[^"\\\r\n])+("|$))|('(?!\[REDACTED_)(?:\\.|[^'\\\r\n])+('|$))|(?!\[REDACTED_|["'])([^\s"',}]+))/gim,
    replace: (_, prefix, dq, dqEnd, sq, sqEnd) => {
      if (dq) return `${prefix}"[REDACTED_SECRET]${dqEnd}`
      if (sq) return `${prefix}'[REDACTED_SECRET]${sqEnd}`
      const isJsonKey = /^"[^"]+"\s*:\s*$/.test(prefix)
      return isJsonKey ? `${prefix}"[REDACTED_SECRET]"` : `${prefix}[REDACTED_SECRET]`
    },
  },
  {
    key: 'email',
    label: 'email',
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replace: () => '[REDACTED_EMAIL]',
  },
  {
    key: 'ip',
    label: 'IP address',
    // Match IPv6 literals (full, compressed with ::, or IPv4-mapped) without matching HH:MM:SS timestamps
    re: /(?<![A-Fa-f0-9:])(?:(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[Ff]{4}:)?(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|::(?:[Ff]{4}:)?(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7})(?![A-Fa-f0-9:])/g,
    replace: () => '[REDACTED_IP]',
  },
  {
    key: 'ip',
    label: 'IP address',
    // Match IPv4 only when all four octets are 0-255 and not part of a longer dotted OID
    re: /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d|\.\d)/g,
    replace: () => '[REDACTED_IP]',
  },
]

const LABELS = Object.fromEntries(RULES.map((r) => [r.key, r.label]))

export function redactText(input) {
  let out = String(input ?? '')
  const counts = {}

  for (const rule of RULES) {
    out = out.replace(rule.re, (...args) => {
      counts[rule.key] = (counts[rule.key] || 0) + 1
      return rule.replace(...args)
    })
  }

  const total = Object.values(counts).reduce((sum, n) => sum + n, 0)
  return { text: out, counts, total }
}

export function formatRedactionSummary(counts) {
  const parts = Object.entries(counts)
    .filter(([, n]) => n > 0)
    .map(([k, n]) => {
      const label = LABELS[k] || k
      return `${n} ${label}${n === 1 ? '' : label.endsWith('s') ? 'es' : 's'}`
    })
  return parts.join(', ')
}
