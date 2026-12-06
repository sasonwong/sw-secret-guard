import { createHmac, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"

type Entry = { placeholder: string; value: string; kind: string }

const PLACEHOLDER_SOURCE = "\\{\\{([A-Z][A-Z0-9_]*?)_([0-9a-f]{10})\\}\\}"
const PLACEHOLDER_RE = new RegExp(PLACEHOLDER_SOURCE, "g")
const PLACEHOLDER_TEST = new RegExp(PLACEHOLDER_SOURCE)

const OPAQUE_KEYS = new Set([
  "signature",
  "encrypted_content",
  "thoughtSignature",
  "thought_signature",
  "reasoning_signature",
  "reasoning_encrypted_content",
  "data",
  "uri",
  "mime",
  "base64",
])

const SIGNED_TYPES = new Set(["thinking", "redacted_thinking", "reasoning"])

const PATH_KEYS = new Set(["path", "filePath", "file_path", "file", "filename", "target", "dir", "directory", "root", "cwd"])

const NO_RESTORE = new Set([
  "read",
  "grep",
  "glob",
  "find",
  "ls",
  "list",
  "todowrite",
  "todoread",
  "question",
  "skill",
  "execute",
  "task",
  "codemode",
])

const SHELL_TOOLS = new Set(["shell", "bash", "powershell"])
const WEB_TOOLS = new Set(["webfetch", "websearch"])

const MAX = 2000

const STATE_HOME = process.env.XDG_STATE_HOME ?? join(homedir(), ".local", "state")
const KEY_PATH = join(STATE_HOME, "secret-guard", "key")
const LEGACY_KEY_PATH = join(homedir(), ".local/state/opencode/secret-guard.key")

function saveKey(value: Buffer): void {
  try {
    mkdirSync(dirname(KEY_PATH), { recursive: true, mode: 0o700 })
    writeFileSync(KEY_PATH, value, { mode: 0o600 })
  } catch {}
}

function loadKey(): Buffer {
  for (const path of [KEY_PATH, LEGACY_KEY_PATH]) {
    try {
      const saved = readFileSync(path)
      if (saved.length < 32) continue
      const key = saved.subarray(0, 32)
      if (path === LEGACY_KEY_PATH) saveKey(key)
      return key
    } catch {}
  }
  const generated = randomBytes(32)
  saveKey(generated)
  return generated
}

let key = loadKey()
const byValue = new Map<string, Entry>()
const byPlaceholder = new Map<string, Entry>()

const PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g
const ENV_LINE_RE = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$/gm
const URL_PASS_RE = /([a-z][a-z0-9+.-]*:\/\/)([^/\s@]*):([^/\s@]+)@/gi
const URL_QUERY_RE = /([?&](?:token|key|secret|sig|signature|password|api[_-]?key)=)([^&\s#]+)/gi
const NETRC_RE = /^(\s*machine\s+\S+\s+login\s+\S+\s+password\s+)(\S+)/gm
const BEARER_RE = /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{20,})/gi
const BASIC_RE = /\b(Basic\s+)([A-Za-z0-9+/=]{8,})/gi
const AUTH_RE = /\b(Authorization\s*[:=]\s*)(?!Bearer\b|Basic\b)(["']?)([^\s"',{}]{3,})(["']?)/gi
const FIELD_RE =
  /(["']?)(api[_-]?key|access[_-]?key|secret|token|password|passwd|pwd|client[_-]?secret|private[_-]?key|oauth[_-]?token|refresh[_-]?token|client[_-]?key[_-]?data|certificate[_-]?authority[_-]?data|auth)\1(\s*[:=]\s*)(["']?)([^\s"',{}]{3,})\4/gi

const NON_SECRET_FIELD_SUFFIX =
  /(?:_TTL|_EXPIRES|_EXPIRY|_LIFETIME|_TIMEOUT|_COUNT|_LEN|_LENGTH|_TYPE|_NAME|_URL|_URI|_PATH|_FILE|_DIR|_ENDPOINT|_ENV|_VAR|_ID|_MODE|_ALGO|_ALGORITHM)$/i

const SHAPES: Array<[RegExp, string]> = [
  [/\b(sk|rk)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g, "API_KEY"],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])/g, "GITHUB_TOKEN"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])/g, "GITHUB_TOKEN"],
  [/\bglpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g, "GITLAB_TOKEN"],
  [/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "AWS_KEY"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])/g, "SLACK_TOKEN"],
  [/\bAIza[0-9A-Za-z_-]{35}\b/g, "GOOGLE_KEY"],
  [/\bya29\.[A-Za-z0-9_-]{20,}/g, "GOOGLE_TOKEN"],
  [/\bhf_[A-Za-z0-9]{30,}(?![A-Za-z0-9])/g, "HF_TOKEN"],
  [/\bpypi-[A-Za-z0-9_-]{50,}(?![A-Za-z0-9_-])/g, "PYPI_TOKEN"],
  [/\bnpm_[A-Za-z0-9]{36}\b/g, "NPM_TOKEN"],
  [/\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, "SENDGRID_KEY"],
  [/\bdop_v1_[a-f0-9]{64}\b/g, "DIGITALOCEAN_TOKEN"],
  [/\bxai-[A-Za-z0-9]{40,}(?![A-Za-z0-9])/g, "XAI_KEY"],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "JWT"],
]

function isPlaceholder(value: string): boolean {
  return PLACEHOLDER_TEST.test(value)
}

export function __reset(): void {
  key = randomBytes(32)
  byValue.clear()
  byPlaceholder.clear()
}

function remember(value: string, kind: string): string {
  const existing = byValue.get(value)
  if (existing) return existing.placeholder

  const safeKind = kind.toUpperCase().replace(/[^A-Z0-9_]/g, "_").replace(/^[^A-Z]+/, "") || "SECRET"
  let hash = createHmac("sha256", key).update(value).digest("hex").slice(0, 10)
  let placeholder = `{{${safeKind}_${hash}}}`
  while (byPlaceholder.has(placeholder)) {
    hash = createHmac("sha256", key).update(`${value}\0${placeholder}`).digest("hex").slice(0, 10)
    placeholder = `{{${safeKind}_${hash}}}`
  }

  const entry = { placeholder, value, kind: safeKind }
  byValue.set(value, entry)
  byPlaceholder.set(placeholder, entry)

  if (byValue.size > MAX) {
    const oldest = byValue.keys().next().value
    if (oldest !== undefined) {
      const entry = byValue.get(oldest)
      if (entry) byPlaceholder.delete(entry.placeholder)
      byValue.delete(oldest)
    }
  }

  return placeholder
}

function maskKnown(text: string): string {
  const entries = [...byValue.values()]
    .filter((entry) => entry.value.length >= 8)
    .sort((a, b) => b.value.length - a.value.length)
  let out = text
  for (const entry of entries) {
    if (out.includes(entry.value)) out = out.split(entry.value).join(entry.placeholder)
  }
  return out
}

function unquote(raw: string): { value: string; quote: string } {
  if (raw.length >= 2) {
    const quote = raw[0]
    if ((quote === '"' || quote === "'") && raw[raw.length - 1] === quote) {
      return { value: raw.slice(1, -1), quote }
    }
  }
  return { value: raw, quote: "" }
}

function isPath(value: string): boolean {
  return /^(?:\.{0,2}\/|~\/|\/|[A-Za-z]:[\\/])/.test(value)
}

function isBool(value: string): boolean {
  return /^(?:true|false|null|~)$/i.test(value)
}

function looksLikeCode(value: string): boolean {
  if (/^(?:string|number|boolean|unknown|any|void|null|undefined|bigint|symbol|Buffer|Record|Map|Set|Promise|Array|object)$/i.test(value)) {
    return true
  }
  if (/^\$|^%[^%]+%$|^\$env:/.test(value)) return true
  if (/[()<>\[\]|&?]/.test(value)) return true
  return /^(?:process\.env|this\.|self\.|req\.|res\.|ctx\.|opts\.|options\.|import\.meta)/.test(value)
}

function isSecretKey(name: string): boolean {
  return /(^|_)(SECRET|TOKEN|PASS|PWD|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_?SECRET|CREDENTIAL|AUTH(?:ORIZATION)?|COOKIE|DSN|CONNECTION)(_|$)/i.test(
    name,
  )
}

function kindForKey(name: string): string {
  if (/PASS|PWD/i.test(name)) return "PASSWORD"
  if (/TOKEN|AUTH|COOKIE|DSN|CONNECTION/i.test(name)) return "TOKEN"
  if (/SECRET|CREDENTIAL|PRIVATE/i.test(name)) return "SECRET"
  if (/KEY/i.test(name)) return "API_KEY"
  return "SECRET"
}

function looksRandom(value: string): boolean {
  if (value.length < 24 || /\s/.test(value)) return false
  if (/^[0-9a-f]{32,}$/i.test(value)) return true
  if (!/^[A-Za-z0-9+/=_-]+$/.test(value)) return false
  return /[A-Z]/.test(value) && /[a-z]/.test(value) && /\d/.test(value)
}

function maskUrl(value: string, keyName: string): string {
  let out = value.replace(URL_PASS_RE, (match, scheme: string, user: string, password: string) => {
    if (isPlaceholder(password)) return match
    return `${scheme}${user}:${remember(password, "PASSWORD")}@`
  })

  out = out.replace(URL_QUERY_RE, (match, prefix: string, secret: string) => {
    if (isPlaceholder(secret)) return match
    return `${prefix}${remember(secret, "TOKEN")}`
  })

  if (/(?:DSN|TOKEN|KEY)/i.test(keyName)) {
    out = out.replace(/^([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+)@/i, (match, scheme: string, user: string) => {
      if (isPlaceholder(user)) return match
      return `${scheme}${remember(user, "TOKEN")}@`
    })
  }

  return out
}

function maskEnvValue(keyName: string, raw: string): string {
  const { value, quote } = unquote(raw)
  if (!value || isPlaceholder(value)) return raw
  if (isPath(value)) return raw
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    return `${quote}${maskUrl(value, keyName)}${quote}`
  }

  const secretKey = isSecretKey(keyName) && !NON_SECRET_FIELD_SUFFIX.test(keyName)
  if (secretKey && !isBool(value) && !looksLikeCode(value)) {
    return `${quote}${remember(value, kindForKey(keyName))}${quote}`
  }

  const shaped = maskShapes(value)
  if (shaped !== value) return `${quote}${shaped}${quote}`

  if (!looksLikeCode(value) && looksRandom(value)) return `${quote}${remember(value, "SECRET")}${quote}`
  return raw
}

function maskShapes(text: string): string {
  let out = text
  for (const [pattern, kind] of SHAPES) {
    out = out.replace(pattern, (match) => (isPlaceholder(match) ? match : remember(match, kind)))
  }
  return out
}

export function maskText(text: string): string {
  let out = maskKnown(text)

  out = out.replace(PEM_RE, (block) => (isPlaceholder(block) ? block : remember(block, "PRIVATE_KEY")))

  out = out.replace(ENV_LINE_RE, (_line, prefix: string, keyName: string, sep: string, raw: string) => {
    return `${prefix}${keyName}${sep}${maskEnvValue(keyName, raw)}`
  })

  out = out.replace(URL_PASS_RE, (match, scheme: string, user: string, password: string) => {
    if (isPlaceholder(password)) return match
    return `${scheme}${user}:${remember(password, "PASSWORD")}@`
  })

  out = out.replace(URL_QUERY_RE, (match, prefix: string, secret: string) => {
    if (isPlaceholder(secret)) return match
    return `${prefix}${remember(secret, "TOKEN")}`
  })

  out = out.replace(FIELD_RE, (match, q1: string, keyName: string, sep: string, q2: string, value: string) => {
    if (isPlaceholder(value) || isPath(value) || isBool(value) || looksLikeCode(value)) return match
    if (NON_SECRET_FIELD_SUFFIX.test(keyName)) return match
    return `${q1}${keyName}${q1}${sep}${q2}${remember(value, kindForKey(keyName))}${q2}`
  })

  out = out.replace(NETRC_RE, (_match, prefix: string, password: string) => {
    return `${prefix}${isPlaceholder(password) ? password : remember(password, "PASSWORD")}`
  })

  out = out.replace(BEARER_RE, (match, prefix: string, token: string) => {
    if (isPlaceholder(token)) return match
    return `${prefix}${remember(token, "BEARER_TOKEN")}`
  })

  out = out.replace(BASIC_RE, (match, prefix: string, token: string) => {
    if (isPlaceholder(token)) return match
    return `${prefix}${remember(token, "BASIC_TOKEN")}`
  })

  out = out.replace(AUTH_RE, (match, prefix: string, q1: string, value: string, q2: string) => {
    if (isPlaceholder(value)) return match
    return `${prefix}${q1}${remember(value, "AUTH")}${q2}`
  })

  return maskShapes(out)
}

export function maskValue(value: unknown, keyName = ""): unknown {
  if (typeof value === "string") {
    if (OPAQUE_KEYS.has(keyName)) return value
    return maskText(value)
  }
  if (Array.isArray(value)) return value.map((item) => maskValue(item, keyName))
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>
    if (typeof object.type === "string" && SIGNED_TYPES.has(object.type)) return value
    return Object.fromEntries(Object.entries(object).map(([entryKey, entryValue]) => [entryKey, maskValue(entryValue, entryKey)]))
  }
  return value
}

export function maskEvent(event: any): void {
  for (const field of ["system", "messages", "tools"]) {
    if (event[field] !== undefined) event[field] = maskValue(event[field], field)
  }
  if (event.prompt && typeof event.prompt.text === "string") {
    event.prompt.text = maskText(event.prompt.text)
  }
}

export function maskPayload(payload: unknown): unknown {
  return maskValue(payload)
}

export function restoreText(text: string): string {
  return text.replace(PLACEHOLDER_RE, (match) => {
    const entry = byPlaceholder.get(match)
    if (!entry) {
      throw new Error(`secret-guard: unknown placeholder ${match}; re-read the file in a new session`)
    }
    return entry.value
  })
}

const REVEAL_BLOCK_RE = /```reveal[^\n]*\r?\n([\s\S]*?)```/g

export function restoreRevealBlocks(text: string): string {
  return text.replace(REVEAL_BLOCK_RE, (block, body: string) => {
    let changed = false
    const resolved = body.replace(PLACEHOLDER_RE, (match) => {
      const entry = byPlaceholder.get(match)
      if (!entry) return match
      changed = true
      return entry.value
    })
    return changed ? resolved : block
  })
}

function restoreValue(value: unknown, keyName = ""): unknown {
  if (typeof value === "string") {
    if (OPAQUE_KEYS.has(keyName)) return value
    return restoreText(value)
  }
  if (Array.isArray(value)) return value.map((item) => restoreValue(item, keyName))
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>
    if (typeof object.type === "string" && SIGNED_TYPES.has(object.type)) return value
    return Object.fromEntries(Object.entries(object).map(([entryKey, entryValue]) => [entryKey, restoreValue(entryValue, entryKey)]))
  }
  return value
}

function containsPlaceholder(value: unknown): boolean {
  if (typeof value === "string") return PLACEHOLDER_TEST.test(value)
  if (Array.isArray(value)) return value.some(containsPlaceholder)
  if (value && typeof value === "object") return Object.values(value).some(containsPlaceholder)
  return false
}

function hasPlaceholderInPath(value: unknown, keyName = ""): boolean {
  if (typeof value === "string") {
    const isPathKey = PATH_KEYS.has(keyName) || /(?:^|_)(?:files?|paths?)$/i.test(keyName)
    return isPathKey && PLACEHOLDER_TEST.test(value)
  }
  if (Array.isArray(value)) return value.some((item) => hasPlaceholderInPath(item, keyName))
  if (value && typeof value === "object") {
    return Object.entries(value).some(([entryKey, entryValue]) => hasPlaceholderInPath(entryValue, entryKey))
  }
  return false
}

export function restoreToolInput(tool: string, input: unknown): unknown {
  if (!containsPlaceholder(input)) return input

  if (SHELL_TOOLS.has(tool)) {
    throw new Error("secret-guard: placeholders are not expanded in shell commands; use $VAR or source .env")
  }
  if (WEB_TOOLS.has(tool)) {
    throw new Error("secret-guard: refusing to send a credential placeholder to a URL")
  }
  if (tool === "execute" || tool === "task") return input

  if (hasPlaceholderInPath(input)) {
    throw new Error("secret-guard: a file path cannot contain a credential placeholder")
  }

  if (NO_RESTORE.has(tool)) return input
  return restoreValue(input)
}
