/**
 * VMware Workstation control for DeepSeek Harness.
 *
 * The bundle is host-only and dependency-free: it registers a small set of
 * model tools backed by VMware's vmrun.exe. The host saves screenshots in its
 * own configured directory and never exposes guest passwords in tool results.
 */

import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { TextDecoder } from 'node:util'

export const name = 'vm-control'
export const inject = ['tools']

const DEFAULT_CONFIG = {
  vmrunPath: '',
  vmRoots: [],
  vmPaths: [],
  guestUser: '',
  guestPasswordRef: 'DSH_VM_GUEST_PASSWORD',
  guestAccounts: {},
  scanDepth: 4,
  commandTimeoutMs: 120_000,
  lifecycleTimeoutMs: 180_000,
  copyTimeoutMs: 60_000,
  maxOutputChars: 60_000,
  screenshotDir: path.join(os.tmpdir(), 'dsh-vm-control', 'screenshots'),
}

const POWER_ACTIONS = [
  'start',
  'shutdown',
  'power_off',
  'suspend',
  'pause',
  'unpause',
  'reset',
]

const SNAPSHOT_ACTIONS = ['list', 'create', 'revert', 'delete']
const SHELLS = ['sh', 'bash', 'cmd']

const RESULT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    summary: { type: 'string' },
    data: {},
  },
  required: ['summary'],
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function positiveInteger(value, label, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`vm-control: config.${label} must be an integer between ${min} and ${max}`)
  }
  return value
}

function stringArray(value, label) {
  if (!Array.isArray(value) || value.some(item => typeof item !== 'string')) {
    throw new Error(`vm-control: config.${label} must be an array of strings`)
  }
  return value.map(item => item.trim()).filter(Boolean)
}

/**
 * Apply defaults and validate the operator-supplied plugin configuration.
 * This runs at activation so mistakes are reported instead of surfacing as
 * surprising tool behavior later.
 */
export function normalizeConfig(raw = {}) {
  if (!isPlainObject(raw)) throw new Error('vm-control: config must be an object')

  const vmrunPath = raw.vmrunPath ?? DEFAULT_CONFIG.vmrunPath
  const guestUser = raw.guestUser ?? DEFAULT_CONFIG.guestUser
  const guestPasswordRef = raw.guestPasswordRef ?? DEFAULT_CONFIG.guestPasswordRef
  const screenshotDir = raw.screenshotDir ?? DEFAULT_CONFIG.screenshotDir
  if (typeof vmrunPath !== 'string') throw new Error('vm-control: config.vmrunPath must be a string')
  if (typeof guestUser !== 'string') throw new Error('vm-control: config.guestUser must be a string')
  if (typeof guestPasswordRef !== 'string') throw new Error('vm-control: config.guestPasswordRef must be a string')
  if (typeof screenshotDir !== 'string' || screenshotDir.trim() === '') {
    throw new Error('vm-control: config.screenshotDir must be a non-empty string')
  }

  const accounts = raw.guestAccounts ?? DEFAULT_CONFIG.guestAccounts
  if (!isPlainObject(accounts)) throw new Error('vm-control: config.guestAccounts must be an object')
  const guestAccounts = {}
  for (const [key, candidate] of Object.entries(accounts)) {
    if (key.trim() === '' || !isPlainObject(candidate)) {
      throw new Error('vm-control: each config.guestAccounts entry must be an object with a non-empty key')
    }
    const entry = {}
    if (candidate.user !== undefined) {
      if (typeof candidate.user !== 'string') {
        throw new Error(`vm-control: config.guestAccounts[${JSON.stringify(key)}].user must be a string`)
      }
      entry.user = candidate.user
    }
    if (candidate.passwordRef !== undefined) {
      if (typeof candidate.passwordRef !== 'string') {
        throw new Error(`vm-control: config.guestAccounts[${JSON.stringify(key)}].passwordRef must be a string`)
      }
      entry.passwordRef = candidate.passwordRef
    }
    guestAccounts[key] = entry
  }

  return {
    vmrunPath: vmrunPath.trim(),
    vmRoots: stringArray(raw.vmRoots ?? DEFAULT_CONFIG.vmRoots, 'vmRoots'),
    vmPaths: stringArray(raw.vmPaths ?? DEFAULT_CONFIG.vmPaths, 'vmPaths'),
    guestUser: guestUser.trim(),
    guestPasswordRef: guestPasswordRef.trim(),
    guestAccounts,
    scanDepth: positiveInteger(raw.scanDepth ?? DEFAULT_CONFIG.scanDepth, 'scanDepth', 0, 12),
    commandTimeoutMs: positiveInteger(raw.commandTimeoutMs ?? DEFAULT_CONFIG.commandTimeoutMs, 'commandTimeoutMs', 1_000, 1_800_000),
    lifecycleTimeoutMs: positiveInteger(raw.lifecycleTimeoutMs ?? DEFAULT_CONFIG.lifecycleTimeoutMs, 'lifecycleTimeoutMs', 1_000, 1_800_000),
    copyTimeoutMs: positiveInteger(raw.copyTimeoutMs ?? DEFAULT_CONFIG.copyTimeoutMs, 'copyTimeoutMs', 1_000, 1_800_000),
    maxOutputChars: positiveInteger(raw.maxOutputChars ?? DEFAULT_CONFIG.maxOutputChars, 'maxOutputChars', 256, 500_000),
    screenshotDir: path.resolve(screenshotDir),
  }
}

/** Decode bytes emitted by Windows vmrun, which is normally UTF-8 or the system ANSI code page. */
export function decodeVmwareBytes(value) {
  const buffer = Buffer.isBuffer(value) ? value : Buffer.from(value ?? [])
  if (buffer.length === 0) return ''
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) {
    try { return new TextDecoder('utf-16le').decode(buffer) } catch { /* fall through */ }
  }
  if (buffer.length >= 2 && buffer[0] === 0xfe && buffer[1] === 0xff) {
    try { return new TextDecoder('utf-16be').decode(buffer) } catch { /* fall through */ }
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buffer)
  } catch {
    // Continue with the legacy Windows code page used by VMX files and vmrun.
  }
  try { return new TextDecoder('gbk').decode(buffer) } catch { /* fall through */ }
  return buffer.toString('utf8')
}

function decodeVmxBuffer(buffer) {
  const header = buffer.subarray(0, 256).toString('latin1')
  const match = /\.encoding\s*=\s*"([^"]+)"/i.exec(header)
  if (match !== null) {
    const label = match[1].trim().toLowerCase()
    if (label !== 'utf-8' && label !== 'utf8') {
      try { return new TextDecoder(label).decode(buffer) } catch { /* fall through */ }
    }
  }
  return decodeVmwareBytes(buffer)
}

function toPositiveInteger(value) {
  const parsed = Number.parseInt(String(value ?? ''), 10)
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined
}

/** Extract the small set of VMX fields needed by the inventory and shell defaults. */
export function parseVmxText(text) {
  const fields = {}
  for (const line of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const match = /^\s*([A-Za-z0-9_.-]+)\s*=\s*"([^"]*)"\s*$/.exec(line)
    if (match !== null) fields[match[1]] = match[2]
  }
  return {
    name: (fields.displayName ?? '').trim(),
    guestOS: (fields.guestOS ?? '').trim(),
    cpus: toPositiveInteger(fields.numvcpus),
    memoryMB: toPositiveInteger(fields.memsize),
    checkpointVmState: (fields['checkpoint.vmState'] ?? '').trim(),
  }
}

function guestFamilyOf(guestOS) {
  const value = String(guestOS ?? '').toLowerCase()
  if (/(^|[-_])(windows|win32|win64|winxp|win7|win8|win10|win11|longhorn)/.test(value) || value.includes('windows')) {
    return 'windows'
  }
  if (/(ubuntu|linux|debian|centos|fedora|rhel|red.?hat|suse|opensuse|arch.?linux|linuxmint|kali|manjaro)/.test(value)) {
    return 'linux'
  }
  return 'unknown'
}

/** Parse the path lines printed after vmrun's "Total running VMs" header. */
export function parseVmrunListOutput(text) {
  const result = []
  for (const rawLine of String(text ?? '').replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const line = rawLine.trim()
    if (line === '' || /^Total running VMs:\s*\d+/i.test(line)) continue
    result.push(line.replace(/^"(.*)"$/, '$1'))
  }
  return result
}

/** Parse vmrun listSnapshots output into snapshot names. */
export function parseSnapshotsOutput(text) {
  const snapshots = []
  for (const rawLine of String(text ?? '').replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const line = rawLine.trim()
    if (line === '' || /^Total snapshots:\s*\d+/i.test(line)) continue
    snapshots.push(line)
  }
  return snapshots
}

function normalizePathKey(value) {
  const resolved = path.resolve(String(value)).replace(/[\\/]+$/, '')
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved
}

function shortHash(value) {
  return createHash('sha1').update(value).digest('hex').slice(0, 8)
}

function scanVmxPaths(settings) {
  const found = new Map()
  const add = (candidate) => {
    try {
      const resolved = path.resolve(candidate)
      if (fs.statSync(resolved).isFile() && resolved.toLowerCase().endsWith('.vmx')) {
        found.set(normalizePathKey(resolved), resolved)
      }
    } catch {
      // A configured path that disappeared should not prevent other VMs from being listed.
    }
  }

  for (const candidate of settings.vmPaths) add(candidate)

  let budget = 10_000
  const walk = (directory, depth) => {
    let entries
    try { entries = fs.readdirSync(directory, { withFileTypes: true }) } catch { return }
    for (const entry of entries) {
      if (--budget < 0) {
        throw new Error('vm-control: the VM scan exceeded 10,000 entries. Narrow config.vmRoots or increase scan efficiency.')
      }
      const full = path.join(directory, entry.name)
      if (entry.isDirectory()) {
        if (depth < settings.scanDepth
          && !entry.name.endsWith('.lck')
          && entry.name !== 'node_modules'
          && entry.name !== '.git') {
          walk(full, depth + 1)
        }
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.vmx')) {
        found.set(normalizePathKey(full), path.resolve(full))
      }
    }
  }

  for (const root of settings.vmRoots) walk(path.resolve(root), 0)
  return [...found.values()].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()))
}

function buildVmDescriptor(vmxPath, state) {
  let parsed = { name: '', guestOS: '', cpus: undefined, memoryMB: undefined, checkpointVmState: '' }
  try {
    parsed = parseVmxText(decodeVmxBuffer(fs.readFileSync(vmxPath)))
  } catch {
    // A malformed or unreadable VMX still has a useful path-derived name.
  }
  const vm = {
    name: parsed.name || path.basename(vmxPath, path.extname(vmxPath)),
    path: path.resolve(vmxPath),
    state,
    guestOS: parsed.guestOS || 'unknown',
    guestFamily: guestFamilyOf(parsed.guestOS),
    id: '',
  }
  if (parsed.cpus !== undefined) vm.cpus = parsed.cpus
  if (parsed.memoryMB !== undefined) vm.memoryMB = parsed.memoryMB
  return vm
}

/**
 * Workstation names a suspended VM's state file with a changing hash suffix
 * (for example "Ubuntu-8a16f0ef.vmss") and records it in checkpoint.vmState.
 * Neither vmrun list nor a fixed <name>.vmss path finds that state.
 */
function hasSuspendedState(vmxPath) {
  try {
    const parsed = parseVmxText(decodeVmxBuffer(fs.readFileSync(vmxPath)))
    if (parsed.checkpointVmState !== '') {
      const stateFile = path.isAbsolute(parsed.checkpointVmState)
        ? parsed.checkpointVmState
        : path.join(path.dirname(vmxPath), parsed.checkpointVmState)
      if (fs.existsSync(stateFile)) return true
    }
    const base = path.basename(vmxPath, path.extname(vmxPath)).toLowerCase()
    return fs.readdirSync(path.dirname(vmxPath)).some((name) => {
      const lower = name.toLowerCase()
      return lower.endsWith('.vmss') && (lower === `${base}.vmss` || lower.startsWith(`${base}-`))
    })
  } catch {
    return false
  }
}

function assignVmIds(vms) {
  const groups = new Map()
  for (const vm of vms) {
    const base = path.basename(vm.path, path.extname(vm.path)) || 'vm'
    const key = base.toLowerCase()
    const group = groups.get(key) ?? []
    group.push({ vm, base })
    groups.set(key, group)
  }
  for (const group of groups.values()) {
    if (group.length === 1) {
      group[0].vm.id = group[0].base
    } else {
      for (const { vm, base } of group) vm.id = `${base}-${shortHash(normalizePathKey(vm.path))}`
    }
  }
  return vms
}

function publicVm(vm) {
  const result = {
    id: vm.id,
    name: vm.name,
    path: vm.path,
    state: vm.state,
    guestOS: vm.guestOS,
    guestFamily: vm.guestFamily,
  }
  if (vm.cpus !== undefined) result.cpus = vm.cpus
  if (vm.memoryMB !== undefined) result.memoryMB = vm.memoryMB
  return result
}

/** Locate vmrun.exe from configuration, PATH, or common Workstation locations. */
export function resolveVmrunExecutable(settings) {
  const executableName = process.platform === 'win32' ? 'vmrun.exe' : 'vmrun'
  const pathCandidates = (process.env.PATH ?? '')
    .split(path.delimiter)
    .filter(directory => directory.trim() !== '')
    .map(directory => path.join(directory, executableName))
  const candidates = [
    settings.vmrunPath,
    process.env.DSH_VMRUN_PATH,
    ...pathCandidates,
    'C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe',
    'C:\\Program Files\\VMware\\VMware Workstation\\vmrun.exe',
  ].filter(candidate => typeof candidate === 'string' && candidate.trim() !== '')

  for (const candidate of [...new Set(candidates.map(item => path.resolve(item)))]) {
    try {
      if (fs.statSync(candidate).isFile()) return candidate
    } catch {
      // Try the next candidate.
    }
  }
  throw new Error(
    'vm-control: VMware vmrun.exe was not found. Set config.vmrunPath to the full path of vmrun.exe '
    + '(for example C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe).',
  )
}

function sanitize(text, secrets) {
  let result = String(text ?? '')
  for (const secret of secrets ?? []) {
    if (typeof secret === 'string' && secret.length > 0) result = result.split(secret).join('[redacted]')
  }
  return result
}

function truncateText(text, maxChars) {
  if (text.length <= maxChars) return { text, truncated: false }
  return { text: text.slice(0, maxChars), truncated: true }
}

function abortError() {
  const error = new Error('The VM operation was aborted.')
  error.name = 'AbortError'
  return error
}

function throwIfAborted(signal) {
  if (signal?.aborted) throw abortError()
}

function runExecutable(file, args, options = {}) {
  const { timeoutMs, signal, secrets = [] } = options
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError())
      return
    }
    let child
    try {
      child = execFile(file, args, {
        encoding: 'buffer',
        windowsHide: true,
        maxBuffer: 16 * 1024 * 1024,
        timeout: timeoutMs,
        signal,
      }, (error, stdoutBuffer, stderrBuffer) => {
        const stdout = sanitize(decodeVmwareBytes(Buffer.isBuffer(stdoutBuffer) ? stdoutBuffer : Buffer.from(stdoutBuffer ?? '')), secrets)
        const stderr = sanitize(decodeVmwareBytes(Buffer.isBuffer(stderrBuffer) ? stderrBuffer : Buffer.from(stderrBuffer ?? '')), secrets)
        const errorCode = error !== null && error !== undefined && typeof error.code === 'string' ? error.code : null
        const aborted = signal?.aborted === true || error?.name === 'AbortError' || errorCode === 'ABORT_ERR'
        const timedOut = !aborted && error?.killed === true && errorCode !== 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'
        const code = error === null || error === undefined
          ? 0
          : (typeof error.code === 'number' ? error.code : null)
        resolve({
          ok: error === null || error === undefined,
          code,
          signal: error?.signal ?? null,
          errorCode,
          killed: error?.killed === true,
          timedOut,
          aborted,
          timeoutMs,
          stdout,
          stderr,
        })
      })
    } catch (error) {
      reject(error)
    }
    // On an aborted signal Node invokes the callback with an AbortError; no
    // extra listener is needed here because execFile owns the lifecycle.
    void child
  })
}

function failureFromResult(result, label) {
  if (result.aborted) return abortError()
  if (result.timedOut) {
    return new Error(
      `${label} timed out after ${Math.round((result.timeoutMs ?? 0) / 1000)} seconds. `
      + 'The host-side vmrun process was stopped; a guest command may still be running.',
    )
  }
  if (result.errorCode === 'ENOENT') {
    return new Error('vm-control: vmrun.exe could not be started. Check config.vmrunPath.')
  }
  if (result.errorCode === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
    return new Error(`${label}: vmrun produced more output than vm-control can buffer.`)
  }
  const output = [result.stderr.trim(), result.stdout.trim()].filter(Boolean).join('\n')
  const status = result.code !== null && result.code !== undefined
    ? `exit code ${result.code}`
    : (result.signal ? `signal ${result.signal}` : (result.errorCode ?? 'unknown error'))
  return new Error(`${label} failed (${status})${output ? `: ${truncateText(output, 2_000).text}` : ''}`)
}

function authArgs(credentials) {
  return ['-gu', credentials.user, '-gp', credentials.password]
}

function shQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`
}

/** Build the small shell wrapper that records exit status and bounded output files. */
export function buildGuestScript({ shell, command, cwd, outPath, errPath, rcPath }) {
  if (shell === 'cmd') {
    const lines = ['@echo off', 'setlocal EnableExtensions']
    if (cwd) lines.push(`cd /d "${cwd.replace(/"/g, '""')}"`)
    lines.push(`call ${command} > "${outPath}" 2> "${errPath}"`)
    lines.push('set DSHVM_RC=%ERRORLEVEL%')
    lines.push(`> "${rcPath}" echo %DSHVM_RC%`)
    lines.push('exit /b 0')
    return lines.join('\r\n')
  }

  const lines = []
  if (cwd) {
    lines.push(
      `if ! cd -- ${shQuote(cwd)} 2>${shQuote(errPath)}; then `
      + `: >${shQuote(outPath)}; printf 1 >${shQuote(rcPath)}; exit 0; fi`,
    )
  }
  lines.push('(')
  lines.push(command)
  lines.push(`) >${shQuote(outPath)} 2>${shQuote(errPath)}`)
  lines.push('__dsh_vm_rc=$?')
  lines.push(`printf '%s' "$__dsh_vm_rc" >${shQuote(rcPath)}`)
  lines.push('exit 0')
  return lines.join('\n')
}

function isAbsoluteGuestPath(family, guestPath) {
  if (family === 'windows') return /^[A-Za-z]:[\\/]/.test(guestPath) || guestPath.startsWith('\\\\')
  if (family === 'linux') return guestPath.startsWith('/')
  return guestPath.startsWith('/') || /^[A-Za-z]:[\\/]/.test(guestPath) || guestPath.startsWith('\\\\')
}

function readHead(file, maxBytes) {
  const fd = fs.openSync(file, 'r')
  try {
    const size = fs.fstatSync(fd).size
    const length = Math.min(size, maxBytes)
    const buffer = Buffer.allocUnsafe(length)
    const bytesRead = fs.readSync(fd, buffer, 0, length, 0)
    return { buffer: buffer.subarray(0, bytesRead), size }
  } finally {
    fs.closeSync(fd)
  }
}

function readTail(file, maxBytes) {
  const fd = fs.openSync(file, 'r')
  try {
    const size = fs.fstatSync(fd).size
    const start = Math.max(0, size - maxBytes)
    const length = size - start
    const buffer = Buffer.allocUnsafe(length)
    const bytesRead = fs.readSync(fd, buffer, 0, length, start)
    return buffer.subarray(0, bytesRead)
  } finally {
    fs.closeSync(fd)
  }
}

/**
 * Workstation's supported queries report a paused VM as "on" and keep it in
 * vmrun list. The VM process does write its pause/resume transition to the
 * current vmware.log, so use the newest transition there as a best-effort
 * refinement. The newest power-on rotates in a fresh log, which reads as
 * running (the absence of a pause transition).
 */
function isPausedInVmwareLog(vmxPath) {
  try {
    const log = decodeVmwareBytes(readTail(path.join(path.dirname(vmxPath), 'vmware.log'), 2 * 1024 * 1024))
    let paused = false
    let found = false
    for (const match of log.matchAll(/VMAutomation_Pause:\s*pause\s*=\s*(TRUE|FALSE)/gi)) {
      paused = match[1].toUpperCase() === 'TRUE'
      found = true
    }
    return found && paused
  } catch {
    return false
  }
}

function decodeGuestOutput(buffer, guestFamily) {
  if (guestFamily === 'windows') return decodeVmwareBytes(buffer)
  return new TextDecoder('utf-8').decode(buffer)
}

function outputBlock(label, text, truncated) {
  const body = text.length > 0 ? text.replace(/\s+$/, '') : '(empty)'
  return `--- ${label} ---\n${body}${truncated ? `\n[${label} truncated]` : ''}`
}

function replaceUndefined(value) {
  if (Array.isArray(value)) return value.map(replaceUndefined)
  if (isPlainObject(value)) {
    const result = {}
    for (const [key, entry] of Object.entries(value)) {
      if (entry !== undefined) result[key] = replaceUndefined(entry)
    }
    return result
  }
  return value
}

/**
 * Build the tool-facing VM operations. `deps.vmrun` and `deps.credentials` are
 * injection points for tests; in production they are backed by vmrun.exe and
 * the Harness credential service.
 */
export function createVmControl(config = {}, deps = {}) {
  const settings = normalizeConfig(config)
  const credentialService = deps.credentials
  let resolvedVmrunPath

  const runVm = deps.vmrun ?? (async (args, options = {}) => {
    resolvedVmrunPath ??= resolveVmrunExecutable(settings)
    return await runExecutable(resolvedVmrunPath, ['-T', 'ws', ...args], options)
  })

  async function inventory(signal) {
    const listResult = await runVm(['list'], { timeoutMs: 30_000, signal })
    if (!listResult.ok) throw failureFromResult(listResult, 'vmrun list')
    const runningPaths = parseVmrunListOutput(listResult.stdout)
    const runningKeys = new Set(runningPaths.map(normalizePathKey))
    const paths = scanVmxPaths(settings)
    const known = new Set(paths.map(normalizePathKey))
    for (const runningPath of runningPaths) {
      const key = normalizePathKey(runningPath)
      if (!known.has(key)) {
        known.add(key)
        paths.push(path.resolve(runningPath))
      }
    }
    const vms = assignVmIds(paths.map((vmxPath) => {
      let state = 'stopped'
      if (runningKeys.has(normalizePathKey(vmxPath))) {
        state = isPausedInVmwareLog(vmxPath) ? 'paused' : 'running'
      }
      else if (hasSuspendedState(vmxPath)) state = 'suspended'
      return buildVmDescriptor(vmxPath, state)
    }))
    vms.sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id))
    return { vms, runningKeys }
  }

  async function listVms(signal) {
    const { vms } = await inventory(signal)
    if (vms.length === 0) {
      const roots = settings.vmRoots.length > 0 ? settings.vmRoots.join(', ') : '(none configured)'
      return {
        summary: `No VMware virtual machines were found in the configured roots: ${roots}. Add a VM folder to vmRoots or pass an absolute .vmx path to other vm tools.`,
        data: { vms: [] },
      }
    }
    const lines = vms.map(vm => `- ${vm.name} [id: ${vm.id}] — ${vm.state} — guestOS ${vm.guestOS} — ${vm.path}`)
    return {
      summary: `VMware Workstation VMs (${vms.length}):\n${lines.join('\n')}`,
      data: { vms: vms.map(publicVm) },
    }
  }

  async function resolveVm(ref, signal) {
    const query = typeof ref === 'string' ? ref.trim() : ''
    if (query === '') throw new Error('A VM id, display name, or absolute .vmx path is required.')
    const { vms, runningKeys } = await inventory(signal)
    const lower = query.toLowerCase()
    const looksLikePath = path.isAbsolute(query) || /[\\/]/.test(query)
    const pathKey = looksLikePath ? normalizePathKey(query) : undefined
    const matches = vms.filter(vm =>
      vm.id.toLowerCase() === lower
      || vm.name.toLowerCase() === lower
      || (looksLikePath && normalizePathKey(vm.path) === pathKey))
    if (matches.length === 1) return matches[0]
    if (matches.length > 1) {
      throw new Error(
        `VM reference "${query}" is ambiguous. Matches: ${matches.map(vm => `${vm.id} (${vm.path})`).join('; ')}. `
        + 'Pass the exact id or absolute .vmx path.',
      )
    }

    if (looksLikePath && /\.vmx$/i.test(query)) {
      const absolute = path.resolve(query)
      let stat
      try { stat = fs.statSync(absolute) } catch { /* report below */ }
      if (stat?.isFile()) {
        let state = 'stopped'
        if (runningKeys.has(normalizePathKey(absolute))) {
          state = isPausedInVmwareLog(absolute) ? 'paused' : 'running'
        }
        else if (hasSuspendedState(absolute)) state = 'suspended'
        const vm = buildVmDescriptor(absolute, state)
        const base = path.basename(absolute, path.extname(absolute)) || 'vm'
        vm.id = vms.some(existing => existing.id.toLowerCase() === base.toLowerCase())
          ? `${base}-${shortHash(normalizePathKey(absolute))}`
          : base
        return vm
      }
      throw new Error(`VM path not found: ${absolute}`)
    }

    const hint = vms.length === 0
      ? 'No VMs were found by vm_list; pass an absolute .vmx path or add its folder to vmRoots.'
      : `Known VMs: ${vms.map(vm => `${vm.id} (${vm.name})`).join('; ')}.`
    throw new Error(`VM "${query}" was not found. ${hint}`)
  }

  function selectGuestAccount(vm) {
    for (const [key, account] of Object.entries(settings.guestAccounts)) {
      if (key.toLowerCase() === vm.id.toLowerCase()
        || key.toLowerCase() === vm.name.toLowerCase()
        || (path.isAbsolute(key) && normalizePathKey(key) === normalizePathKey(vm.path))) {
        return account
      }
    }
    return {}
  }

  async function guestCredentials(vm) {
    const account = selectGuestAccount(vm)
    const user = (account.user ?? settings.guestUser ?? '').trim()
    const passwordRef = (account.passwordRef ?? settings.guestPasswordRef ?? '').trim()
    if (user === '') {
      throw new Error(
        `Guest credentials are not configured for VM "${vm.name}". Set guestUser and guestPasswordRef in the vm-control plugin config `
        + `(or add a guestAccounts entry matching "${vm.id}" or "${vm.path}").`,
      )
    }
    if (passwordRef === '') {
      throw new Error(`Guest credential reference is empty for VM "${vm.name}". Set guestPasswordRef in the vm-control plugin config.`)
    }
    let value
    if (credentialService !== undefined && typeof credentialService.resolve === 'function') {
      const resolved = await credentialService.resolve(passwordRef)
      value = typeof resolved === 'string' ? resolved : resolved?.value
    }
    if ((typeof value !== 'string' || value.length === 0) && typeof process.env[passwordRef] === 'string') {
      value = process.env[passwordRef]
    }
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error(
        `The guest password credential "${passwordRef}" is not set. Add it as a ref named "${passwordRef}" in the DSH credential store `
        + '(the refs section of the Harness credentials file), or provide it in the environment used to launch DSH, then retry.',
      )
    }
    return { user, password: value, passwordRef }
  }

  function requireRunning(vm) {
    if (vm.state === 'running') return
    if (vm.state === 'paused') {
      throw new Error(`VM "${vm.name}" is paused. Resume execution with vm_power action "unpause" before using its guest.`)
    }
    throw new Error(`VM "${vm.name}" is not running (state: ${vm.state}). Start it with vm_power action "start" first.`)
  }

  async function power(vmRef, action, options = {}) {
    if (!POWER_ACTIONS.includes(action)) throw new Error(`Unknown vm_power action: ${String(action)}`)
    if (options.gui !== undefined && typeof options.gui !== 'boolean') throw new Error('vm_power: gui must be a boolean when provided.')
    if (options.gui !== undefined && action !== 'start') throw new Error('vm_power: gui is only valid with action "start".')
    const signal = options.signal
    const vm = await resolveVm(vmRef, signal)
    throwIfAborted(signal)
    if (action === 'start' && vm.state === 'running') {
      return { summary: `VM "${vm.name}" is already running.`, data: { action, vmId: vm.id, vm: vm.name, alreadyRunning: true } }
    }
    if (action === 'start' && vm.state === 'paused') {
      throw new Error(`VM "${vm.name}" is paused. Use vm_power action "unpause" to resume it.`)
    }

    let args
    let summary
    switch (action) {
      case 'start': {
        const gui = options.gui === true
        args = ['start', vm.path, gui ? 'gui' : 'nogui']
        summary = `Started VM "${vm.name}"${gui ? ' with the VMware Workstation window' : ' headlessly'}.`
        break
      }
      case 'shutdown':
        args = ['stop', vm.path, 'soft']
        summary = `Requested a graceful shutdown of VM "${vm.name}".`
        break
      case 'power_off':
        args = ['stop', vm.path, 'hard']
        summary = `Powered off VM "${vm.name}" (hard stop).`
        break
      case 'suspend':
        args = ['suspend', vm.path]
        summary = `Suspended VM "${vm.name}".`
        break
      case 'pause':
        args = ['pause', vm.path]
        summary = `Paused VM "${vm.name}".`
        break
      case 'unpause':
        args = ['unpause', vm.path]
        summary = `Resumed VM "${vm.name}" from pause.`
        break
      case 'reset':
        args = ['reset', vm.path, 'hard']
        summary = `Hard-reset VM "${vm.name}". Unsaved guest state may be lost.`
        break
    }

    const result = await runVm(args, { timeoutMs: settings.lifecycleTimeoutMs, signal })
    if (!result.ok) throw failureFromResult(result, `vmrun ${action}`)
    const output = [result.stderr.trim(), result.stdout.trim()].filter(Boolean).join('\n').trim()
    const data = { action, vmId: vm.id, vm: vm.name, path: vm.path }
    if (output !== '') data.output = truncateText(output, 2_000).text
    return { summary, data }
  }

  function validSnapshotName(name) {
    if (typeof name !== 'string' || name.trim() === '') {
      throw new Error('A snapshot name is required for this action.')
    }
    if (name.length > 256 || /[\r\n\0]/.test(name)) {
      throw new Error('Snapshot names must be at most 256 characters and cannot contain line breaks or NUL characters.')
    }
    if (name.trimStart().startsWith('-')) {
      throw new Error('Snapshot names cannot start with "-".')
    }
    return name.trim()
  }

  async function snapshot(vmRef, action, options = {}) {
    if (!SNAPSHOT_ACTIONS.includes(action)) throw new Error(`Unknown vm_snapshot action: ${String(action)}`)
    const signal = options.signal
    const vm = await resolveVm(vmRef, signal)
    throwIfAborted(signal)
    const timeoutMs = settings.lifecycleTimeoutMs

    if (action === 'list') {
      const result = await runVm(['listSnapshots', vm.path], { timeoutMs, signal })
      if (!result.ok) throw failureFromResult(result, 'vmrun listSnapshots')
      const snapshots = parseSnapshotsOutput(result.stdout)
      const summary = snapshots.length === 0
        ? `No snapshots exist for VM "${vm.name}".`
        : `Snapshots for VM "${vm.name}" (${snapshots.length}):\n${snapshots.map(item => `- ${item}`).join('\n')}`
      return { summary, data: { action, vmId: vm.id, vm: vm.name, snapshots } }
    }

    const snapshotName = validSnapshotName(options.name)
    let args
    let summary
    if (action === 'create') {
      args = ['snapshot', vm.path, snapshotName]
      summary = `Created snapshot "${snapshotName}" for VM "${vm.name}".`
    } else if (action === 'revert') {
      args = ['revertToSnapshot', vm.path, snapshotName]
      summary = `Reverted VM "${vm.name}" to snapshot "${snapshotName}". Current state was replaced by that snapshot.`
    } else {
      if (options.deleteChildren !== undefined && typeof options.deleteChildren !== 'boolean') {
        throw new Error('vm_snapshot: deleteChildren must be a boolean when provided.')
      }
      args = ['deleteSnapshot', vm.path, snapshotName, ...(options.deleteChildren === true ? ['andDeleteChildren'] : [])]
      summary = `Deleted snapshot "${snapshotName}" from VM "${vm.name}"${options.deleteChildren === true ? ' and its children' : ''}.`
    }
    const result = await runVm(args, { timeoutMs, signal })
    if (!result.ok) throw failureFromResult(result, `vmrun ${action} snapshot`)
    const output = [result.stderr.trim(), result.stdout.trim()].filter(Boolean).join('\n').trim()
    const data = { action, vmId: vm.id, vm: vm.name, snapshot: snapshotName }
    if (output !== '') data.output = truncateText(output, 2_000).text
    return { summary, data }
  }

  async function guestExec(vmRef, input = {}, signal) {
    const command = typeof input.command === 'string' ? input.command : ''
    if (command.trim() === '') throw new Error('vm_guest_exec: command must be a non-empty string.')
    if (command.length > 20_000) throw new Error('vm_guest_exec: command is too long (maximum 20,000 characters).')
    const cwd = input.cwd === undefined ? '' : String(input.cwd).trim()
    if (cwd.includes('\0')) throw new Error('vm_guest_exec: cwd cannot contain NUL characters.')

    const vm = await resolveVm(vmRef, signal)
    requireRunning(vm)
    const credentials = await guestCredentials(vm)
    const shell = input.shell ?? (vm.guestFamily === 'windows' ? 'cmd' : 'sh')
    if (!SHELLS.includes(shell)) throw new Error(`vm_guest_exec: shell must be one of ${SHELLS.join(', ')}.`)
    if (vm.guestFamily === 'windows' && shell !== 'cmd') {
      throw new Error(`VM "${vm.name}" is a Windows guest; vm_guest_exec currently supports shell "cmd" for Windows.`)
    }
    if (vm.guestFamily === 'linux' && shell === 'cmd') {
      throw new Error(`VM "${vm.name}" is a Linux guest; use shell "sh" or "bash" instead of "cmd".`)
    }

    const token = `dshvm-${Date.now().toString(36)}-${randomBytes(6).toString('hex')}`
    const tempRoot = shell === 'cmd' ? 'C:\\Windows\\Temp' : '/tmp'
    const sep = shell === 'cmd' ? '\\' : '/'
    const outPath = `${tempRoot}${sep}${token}.out`
    const errPath = `${tempRoot}${sep}${token}.err`
    const rcPath = `${tempRoot}${sep}${token}.rc`
    const interpreter = shell === 'bash' ? '/bin/bash' : (shell === 'sh' ? '/bin/sh' : 'C:\\Windows\\System32\\cmd.exe')
    const script = buildGuestScript({ shell, command, cwd, outPath, errPath, rcPath })
    const secrets = [credentials.password]

    const runResult = await runVm([...authArgs(credentials), 'runScriptInGuest', vm.path, interpreter, script], {
      timeoutMs: settings.commandTimeoutMs,
      signal,
      secrets,
    })
    if (runResult.aborted) throw abortError()
    if (runResult.timedOut) {
      throw new Error(
        `The guest command in VM "${vm.name}" timed out after ${Math.round(settings.commandTimeoutMs / 1000)} seconds. `
        + 'The host-side vmrun process was stopped; the guest process may still be running. No output was retrieved.',
      )
    }
    if (!runResult.ok) throw failureFromResult(runResult, `vmrun runScriptInGuest on "${vm.name}"`)

    const hostDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-vm-control-'))
    let remoteFilesMayExist = true
    try {
      const files = [
        { label: 'stdout', remote: outPath, local: path.join(hostDir, 'stdout') },
        { label: 'stderr', remote: errPath, local: path.join(hostDir, 'stderr') },
        { label: 'exit code', remote: rcPath, local: path.join(hostDir, 'rc') },
      ]
      for (const file of files) {
        const copy = await runVm(
          [...authArgs(credentials), 'CopyFileFromGuestToHost', vm.path, file.remote, file.local],
          { timeoutMs: settings.copyTimeoutMs, signal, secrets },
        )
        if (copy.aborted) throw abortError()
        if (!copy.ok) {
          throw failureFromResult(copy, `vmrun CopyFileFromGuestToHost (${file.label}) on "${vm.name}"`)
        }
      }

      const rcFile = readHead(files[2].local, 1024)
      const exitCode = Number.parseInt(decodeGuestOutput(rcFile.buffer, vm.guestFamily).trim(), 10)
      if (!Number.isSafeInteger(exitCode)) {
        throw new Error(`The guest command on "${vm.name}" finished, but its exit code could not be read.`)
      }

      const maxBytes = Math.max(4_096, settings.maxOutputChars * 4)
      const outFile = readHead(files[0].local, maxBytes)
      const errFile = readHead(files[1].local, maxBytes)
      const stdoutDecoded = decodeGuestOutput(outFile.buffer, vm.guestFamily)
      const stderrDecoded = decodeGuestOutput(errFile.buffer, vm.guestFamily)
      const stdout = truncateText(stdoutDecoded, settings.maxOutputChars)
      const stderr = truncateText(stderrDecoded, settings.maxOutputChars)
      const stdoutTruncated = stdout.truncated || outFile.size > outFile.buffer.length
      const stderrTruncated = stderr.truncated || errFile.size > errFile.buffer.length

      const summary = [
        `Command on VM "${vm.name}" (${shell}) exited with code ${exitCode}.`,
        outputBlock('stdout', stdout.text, stdoutTruncated),
        outputBlock('stderr', stderr.text, stderrTruncated),
      ].join('\n')
      return {
        summary,
        data: {
          vmId: vm.id,
          vm: vm.name,
          shell,
          exitCode,
          stdout: stdout.text,
          stderr: stderr.text,
          stdoutTruncated,
          stderrTruncated,
        },
      }
    } finally {
      try { fs.rmSync(hostDir, { recursive: true, force: true }) } catch { /* best effort */ }
      if (remoteFilesMayExist) {
        for (const remote of [outPath, errPath, rcPath]) {
          try {
            await runVm([...authArgs(credentials), 'deleteFileInGuest', vm.path, remote], {
              timeoutMs: Math.min(settings.copyTimeoutMs, 10_000),
              secrets,
            })
          } catch {
            // Cleanup is best effort; the command result is already authoritative.
          }
        }
      }
      remoteFilesMayExist = false
    }
  }

  async function transferFile(vmRef, input = {}, signal) {
    const direction = input.direction
    if (direction !== 'to_guest' && direction !== 'from_guest') {
      throw new Error('vm_file_transfer: direction must be "to_guest" or "from_guest".')
    }
    const hostPath = typeof input.hostPath === 'string' ? input.hostPath.trim() : ''
    const guestPath = typeof input.guestPath === 'string' ? input.guestPath.trim() : ''
    if (hostPath === '' || guestPath === '') throw new Error('vm_file_transfer: hostPath and guestPath are required.')
    if (!path.isAbsolute(hostPath)) throw new Error('vm_file_transfer: hostPath must be an absolute host path.')
    if (hostPath.includes('\0') || guestPath.includes('\0')) throw new Error('vm_file_transfer: paths cannot contain NUL characters.')

    const vm = await resolveVm(vmRef, signal)
    requireRunning(vm)
    if (!isAbsoluteGuestPath(vm.guestFamily, guestPath)) {
      throw new Error(`vm_file_transfer: guestPath must be an absolute path inside the ${vm.guestFamily} guest.`)
    }
    const credentials = await guestCredentials(vm)
    const secrets = [credentials.password]
    let command
    let summary
    if (direction === 'to_guest') {
      let stat
      try { stat = fs.statSync(hostPath) } catch { /* handled below */ }
      if (stat === undefined || !stat.isFile()) throw new Error(`vm_file_transfer: host file not found or is not a regular file: ${hostPath}`)
      command = 'CopyFileFromHostToGuest'
      summary = `Copied host file "${hostPath}" to guest path "${guestPath}" on VM "${vm.name}".`
    } else {
      try {
        if (!fs.existsSync(hostPath) || !fs.statSync(hostPath).isDirectory()) {
          fs.mkdirSync(path.dirname(hostPath), { recursive: true })
        }
      } catch (error) {
        throw new Error(`vm_file_transfer: cannot prepare the host destination directory: ${error.message}`)
      }
      if (fs.existsSync(hostPath) && fs.statSync(hostPath).isDirectory()) {
        throw new Error(`vm_file_transfer: hostPath is a directory, not a destination file: ${hostPath}`)
      }
      command = 'CopyFileFromGuestToHost'
      summary = `Copied guest file "${guestPath}" from VM "${vm.name}" to host path "${hostPath}".`
    }

    const args = [...authArgs(credentials), command, vm.path]
    if (direction === 'to_guest') args.push(hostPath, guestPath)
    else args.push(guestPath, hostPath)
    const result = await runVm(args, { timeoutMs: settings.copyTimeoutMs, signal, secrets })
    if (result.aborted) throw abortError()
    if (!result.ok) throw failureFromResult(result, `vmrun ${command} on "${vm.name}"`)
    let bytes
    try { bytes = fs.statSync(hostPath).size } catch { /* bytes are optional */ }
    const data = { vmId: vm.id, vm: vm.name, direction, hostPath, guestPath }
    if (bytes !== undefined) data.bytes = bytes
    return { summary, data }
  }

  async function screenshot(vmRef, signal) {
    const vm = await resolveVm(vmRef, signal)
    requireRunning(vm)
    // captureScreen is a VIX guest operation, so Workstation requires guest
    // credentials even though the output lands on the host.
    const credentials = await guestCredentials(vm)
    fs.mkdirSync(settings.screenshotDir, { recursive: true })
    const safeId = vm.id.replace(/[^A-Za-z0-9_-]+/g, '_').slice(0, 48) || 'vm'
    const fileName = `vm-${safeId}-${Date.now()}-${randomBytes(3).toString('hex')}.png`
    const outputPath = path.join(settings.screenshotDir, fileName)
    const result = await runVm([...authArgs(credentials), 'captureScreen', vm.path, outputPath], {
      timeoutMs: settings.lifecycleTimeoutMs,
      signal,
      secrets: [credentials.password],
    })
    if (!result.ok) throw failureFromResult(result, `vmrun captureScreen on "${vm.name}"`)
    let stat
    try { stat = fs.statSync(outputPath) } catch { /* handled below */ }
    if (stat === undefined || !stat.isFile() || stat.size === 0) {
      throw new Error(`vmrun reported success, but no screenshot was written for VM "${vm.name}".`)
    }
    return {
      summary: `Screenshot of VM "${vm.name}" saved to ${outputPath} (${stat.size} bytes). Use read_image to inspect it.`,
      data: { vmId: vm.id, vm: vm.name, path: outputPath, bytes: stat.size },
    }
  }

  return {
    settings,
    listVms,
    resolveVm,
    power,
    snapshot,
    guestExec,
    transferFile,
    screenshot,
  }
}

function toolResultOutput() {
  return {
    schema: RESULT_SCHEMA,
    render: (_args, value) => [{
      type: 'text',
      text: typeof value?.summary === 'string' ? value.summary : 'VM operation completed.',
    }],
  }
}

function callPresentation(title, kind) {
  return (args) => ({
    card: 'generic',
    title,
    kind,
    rawInput: isPlainObject(args) ? args : {},
  })
}

function plainResult(value) {
  return replaceUndefined(value)
}

/**
 * Register the six model-facing tools in the calling tool scope. Every
 * registration is owned by a Cordis effect, so unloading the bundle removes
 * the tools cleanly.
 */
export function apply(ctx, rawConfig = {}) {
  const service = createVmControl(rawConfig, {
    credentials: ctx.get('credentials'),
  })

  const tools = [
    {
      name: 'vm_list',
      description: 'List VMware Workstation virtual machines discovered under the configured roots. Reports each VM id, display name, state (running, paused, suspended, or stopped), guest OS, and absolute .vmx path. Use those identifiers for the other vm tools.',
      host: 'independent',
      parameters: { type: 'object', properties: {}, additionalProperties: false },
      output: toolResultOutput(),
      timeoutMs: 30_000,
      isConcurrencySafe: () => true,
      async execute(_args, exec) {
        return plainResult(await service.listVms(exec.signal))
      },
      presentCall: callPresentation('List VMware VMs', 'read'),
    },
    {
      name: 'vm_power',
      description: 'Control the power state of a VMware Workstation VM. start also resumes a suspended VM; gui=true shows the Workstation window (default is headless). shutdown asks the guest OS to shut down through VMware Tools. power_off and reset are hard operations that may lose unsaved guest data. pause/unpause freeze and resume CPU execution while keeping the VM in memory.',
      host: 'independent',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          vm: { type: 'string', description: 'VM id or display name from vm_list, or an absolute .vmx path.' },
          action: { type: 'string', enum: POWER_ACTIONS, description: 'Power operation to perform.' },
          gui: { type: 'boolean', description: 'Only for action "start": true opens the VMware Workstation window; false starts headlessly. Defaults to false.' },
        },
        required: ['vm', 'action'],
      },
      output: toolResultOutput(),
      timeoutMs: service.settings.lifecycleTimeoutMs + 15_000,
      async execute(args, exec) {
        return plainResult(await service.power(args.vm, args.action, {
          gui: typeof args.gui === 'boolean' ? args.gui : undefined,
          signal: exec.signal,
        }))
      },
      presentCall: (args) => ({
        card: 'generic',
        title: `VM ${typeof args?.action === 'string' ? args.action : 'power'}: ${typeof args?.vm === 'string' ? args.vm : ''}`.trim(),
        kind: 'execute',
        rawInput: args,
      }),
    },
    {
      name: 'vm_snapshot',
      description: 'List or manage snapshots of a VMware Workstation VM. create saves a named snapshot; revert replaces current VM state with that snapshot; delete permanently removes a snapshot and optionally its children. Snapshot names are passed directly to VMware.',
      host: 'independent',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          vm: { type: 'string', description: 'VM id or display name from vm_list, or an absolute .vmx path.' },
          action: { type: 'string', enum: SNAPSHOT_ACTIONS, description: 'Snapshot operation to perform.' },
          name: { type: 'string', description: 'Snapshot name. Required for create, revert, and delete; ignored for list.' },
          deleteChildren: { type: 'boolean', description: 'For action "delete": also delete snapshots that descend from this one.' },
        },
        required: ['vm', 'action'],
      },
      output: toolResultOutput(),
      timeoutMs: service.settings.lifecycleTimeoutMs + 15_000,
      isConcurrencySafe: (args) => args.action === 'list',
      async execute(args, exec) {
        return plainResult(await service.snapshot(args.vm, args.action, {
          name: args.name,
          deleteChildren: typeof args.deleteChildren === 'boolean' ? args.deleteChildren : undefined,
          signal: exec.signal,
        }))
      },
      presentCall: (args) => ({
        card: 'generic',
        title: `VM snapshot ${typeof args?.action === 'string' ? args.action : ''}: ${typeof args?.vm === 'string' ? args.vm : ''}`.trim(),
        kind: 'other',
        rawInput: args,
      }),
    },
    {
      name: 'vm_guest_exec',
      description: 'Run a shell command inside a running VMware Workstation guest through VMware Tools, wait for it to finish, and return its exit code with captured stdout and stderr. Requires VMware Tools plus guestUser and guestPasswordRef (or a matching guestAccounts entry). Linux guests support sh and bash; Windows guests support cmd. Commands are synchronous; on timeout the guest process may continue running.',
      host: 'independent',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          vm: { type: 'string', description: 'VM id or display name from vm_list, or an absolute .vmx path.' },
          command: { type: 'string', description: 'Shell command to run inside the guest.' },
          cwd: { type: 'string', description: 'Optional absolute working directory inside the guest.' },
          shell: { type: 'string', enum: SHELLS, description: 'Optional shell override. Defaults to sh on Linux and cmd on Windows.' },
        },
        required: ['vm', 'command'],
      },
      output: toolResultOutput(),
      timeoutMs: service.settings.commandTimeoutMs + 60_000,
      async execute(args, exec) {
        return plainResult(await service.guestExec(args.vm, {
          command: args.command,
          cwd: args.cwd,
          shell: args.shell,
        }, exec.signal))
      },
      presentCall: (args) => ({
        card: 'generic',
        title: `Run in VM ${typeof args?.vm === 'string' ? args.vm : ''}: ${typeof args?.command === 'string' ? args.command : ''}`.trim(),
        kind: 'execute',
        rawInput: args,
      }),
    },
    {
      name: 'vm_file_transfer',
      description: 'Copy one file between the Harness host and a running VMware Workstation guest. direction "to_guest" copies hostPath to guestPath; "from_guest" copies guestPath to hostPath. Requires VMware Tools plus guest credentials. hostPath must be absolute; guestPath must be absolute in the guest. An existing destination file may be replaced.',
      host: 'independent',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          vm: { type: 'string', description: 'VM id or display name from vm_list, or an absolute .vmx path.' },
          direction: { type: 'string', enum: ['to_guest', 'from_guest'], description: 'Copy direction relative to the guest.' },
          hostPath: { type: 'string', description: 'Absolute path of the file on the Harness host.' },
          guestPath: { type: 'string', description: 'Absolute path of the file inside the guest.' },
        },
        required: ['vm', 'direction', 'hostPath', 'guestPath'],
      },
      output: toolResultOutput(),
      timeoutMs: service.settings.copyTimeoutMs + 30_000,
      async execute(args, exec) {
        return plainResult(await service.transferFile(args.vm, {
          direction: args.direction,
          hostPath: args.hostPath,
          guestPath: args.guestPath,
        }, exec.signal))
      },
      presentCall: (args) => ({
        card: 'generic',
        title: `VM file ${typeof args?.direction === 'string' ? args.direction : ''}: ${typeof args?.hostPath === 'string' ? args.hostPath : ''}`,
        kind: 'other',
        rawInput: args,
      }),
    },
    {
      name: 'vm_screenshot',
      description: 'Capture the current screen of a running VMware Workstation VM to a PNG file on the Harness host and return the saved path. Use read_image to inspect the file. Requires VMware Tools and guest credentials (guestUser and guestPasswordRef, or a matching guestAccounts entry). The VM does not need to be started with the GUI window.',
      host: 'independent',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          vm: { type: 'string', description: 'VM id or display name from vm_list, or an absolute .vmx path.' },
        },
        required: ['vm'],
      },
      output: toolResultOutput(),
      timeoutMs: service.settings.lifecycleTimeoutMs + 15_000,
      async execute(args, exec) {
        return plainResult(await service.screenshot(args.vm, exec.signal))
      },
      presentCall: (args) => ({
        card: 'generic',
        title: `Screenshot VM: ${typeof args?.vm === 'string' ? args.vm : ''}`.trim(),
        kind: 'read',
        rawInput: args,
      }),
    },
  ]

  for (const tool of tools) {
    ctx.effect(() => ctx.tools.register(tool), `vm-control:${tool.name}`)
  }
}
