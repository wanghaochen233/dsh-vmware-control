import test from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'

import {
  apply,
  buildGuestScript,
  createVmControl,
  decodeVmwareBytes,
  normalizeConfig,
  parseSnapshotsOutput,
  parseVmxText,
  parseVmrunListOutput,
} from '../index.js'

const PASS = 's3cr3t-pass'

function ok(overrides = {}) {
  return {
    ok: true,
    code: 0,
    signal: null,
    errorCode: null,
    killed: false,
    timedOut: false,
    aborted: false,
    timeoutMs: 1_000,
    stdout: '',
    stderr: '',
    ...overrides,
  }
}

function fail(overrides = {}) {
  return ok({
    ok: false,
    code: 1,
    stderr: 'vmrun failed',
    ...overrides,
  })
}

function runningList(vmxPath) {
  return `Total running VMs: 1\r\n${vmxPath}\r\n`
}

function makeFixture(t, { running = false } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-vm-control-test-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const vmDir = path.join(root, 'VMs')
  fs.mkdirSync(vmDir, { recursive: true })
  const vmx = path.join(vmDir, 'Ubuntu 测试.vmx')
  fs.writeFileSync(vmx, [
    '.encoding = "UTF-8"',
    'displayName = "中文 Ubuntu"',
    'guestOS = "ubuntu-64"',
    'numvcpus = "2"',
    'memsize = "4096"',
    '',
  ].join('\r\n'), 'utf8')
  const config = {
    vmRoots: [vmDir],
    vmrunPath: 'Z:\\fake\\vmrun.exe',
    guestUser: 'ubuntu',
    guestPasswordRef: 'TEST_PASS',
    screenshotDir: path.join(root, 'screenshots'),
    commandTimeoutMs: 30_000,
    lifecycleTimeoutMs: 30_000,
    copyTimeoutMs: 30_000,
    maxOutputChars: 10_000,
  }
  const credentials = {
    async resolve(ref) {
      return ref === 'TEST_PASS' ? { value: PASS } : undefined
    },
  }
  return { root, vmDir, vmx, config, credentials, isRunning: running }
}

function guestRunner(vmx, calls, state) {
  return async (args) => {
    calls.push([...args])
    if (args[0] === 'list') {
      return ok({ stdout: runningList(vmx) })
    }
    if (args.includes('runScriptInGuest')) {
      state.script = args.at(-1)
      state.interpreter = args.at(-2)
      return ok()
    }
    if (args.includes('CopyFileFromGuestToHost')) {
      const guestPath = args.at(-2)
      const hostPath = args.at(-1)
      if (guestPath.endsWith('.out')) fs.writeFileSync(hostPath, state.stdout)
      else if (guestPath.endsWith('.err')) fs.writeFileSync(hostPath, state.stderr)
      else if (guestPath.endsWith('.rc')) fs.writeFileSync(hostPath, String(state.exitCode))
      else throw new Error(`unexpected guest copy path: ${guestPath}`)
      return ok()
    }
    if (args.includes('deleteFileInGuest')) return ok()
    throw new Error(`unexpected vmrun args: ${JSON.stringify(args)}`)
  }
}

test('parses vmrun list and snapshot output', () => {
  assert.deepEqual(
    parseVmrunListOutput('\uFEFFTotal running VMs: 2\r\nD:\\Linux\\One.vmx\r\nD:\\car\\中文.vmx\r\n'),
    ['D:\\Linux\\One.vmx', 'D:\\car\\中文.vmx'],
  )
  assert.deepEqual(parseVmrunListOutput('Total running VMs: 0\r\n'), [])
  assert.deepEqual(
    parseSnapshotsOutput('Total snapshots: 2\r\nbefore test\r\nclean install\r\n'),
    ['before test', 'clean install'],
  )
  assert.deepEqual(parseSnapshotsOutput('Total snapshots: 0\r\n'), [])
})

test('decodes UTF-8 and GBK VMX display names', () => {
  const utf8 = Buffer.from('displayName = "Ubuntu 测试"\r\nguestOS = "ubuntu-64"\r\n', 'utf8')
  assert.deepEqual(parseVmxText(decodeVmwareBytes(utf8)), {
    name: 'Ubuntu 测试',
    guestOS: 'ubuntu-64',
    cpus: undefined,
    memoryMB: undefined,
    checkpointVmState: '',
  })
  // GBK bytes for 中文 (D6 D0 CE C4).
  const gbk = Buffer.concat([
    Buffer.from('.encoding = "GBK"\r\ndisplayName = "', 'latin1'),
    Buffer.from([0xd6, 0xd0, 0xce, 0xc4]),
    Buffer.from('"\r\nguestOS = "ubuntu-64"\r\n', 'latin1'),
  ])
  assert.equal(parseVmxText(decodeVmwareBytes(gbk)).name, '中文')
})

test('normalizes config and rejects malformed numeric settings', () => {
  const config = normalizeConfig({ vmRoots: [' D:\\Linux '], guestPasswordRef: ' TEST_PASS ' })
  assert.deepEqual(config.vmRoots, ['D:\\Linux'])
  assert.equal(config.guestPasswordRef, 'TEST_PASS')
  assert.equal(config.commandTimeoutMs, 120_000)
  assert.throws(() => normalizeConfig({ scanDepth: 99 }), /scanDepth/)
  assert.throws(() => normalizeConfig({ maxOutputChars: 10 }), /maxOutputChars/)
  assert.throws(() => normalizeConfig({ vmRoots: 'D:\\Linux' }), /vmRoots/)
})

test('lists discovered VMs, resolves ids/names/paths, and reports suspended state', async (t) => {
  const fixture = makeFixture(t, { running: true })
  const { vmx, config, credentials } = fixture
  // Add a second, suspended VM in a nested directory.
  const nested = path.join(fixture.vmDir, 'nested')
  fs.mkdirSync(nested)
  const nestedVmx = path.join(nested, 'worker.vmx')
  fs.writeFileSync(
    nestedVmx,
    'displayName = "Worker"\r\nguestOS = "windows9-64"\r\ncheckpoint.vmState = "worker-8a16f0ef.vmss"\r\n',
    'utf8',
  )
  fs.writeFileSync(path.join(nested, 'worker-8a16f0ef.vmss'), 'saved-state', 'utf8')

  const runner = async (args) => {
    assert.deepEqual(args, ['list'])
    return ok({ stdout: runningList(vmx) })
  }
  const service = createVmControl(config, { vmrun: runner, credentials })
  const listed = await service.listVms()
  assert.match(listed.summary, /VMware Workstation VMs \(2\)/)
  assert.match(listed.summary, /guestOS ubuntu-64/)
  const main = listed.data.vms.find((vm) => vm.name === '中文 Ubuntu')
  const worker = listed.data.vms.find((vm) => vm.name === 'Worker')
  assert.equal(main.state, 'running')
  assert.equal(main.guestFamily, 'linux')
  assert.equal(main.cpus, 2)
  assert.equal(main.memoryMB, 4096)
  assert.equal(worker.state, 'suspended')
  assert.equal(worker.guestFamily, 'windows')

  assert.equal((await service.resolveVm('中文 Ubuntu')).path, vmx)
  assert.equal((await service.resolveVm(vmx)).id, main.id)
  assert.equal((await service.resolveVm(main.id)).name, '中文 Ubuntu')
  await assert.rejects(service.resolveVm('missing-vm'), /was not found/)
})

test('reports a paused VM from the newest pause transition and blocks guest operations', async (t) => {
  const fixture = makeFixture(t, { running: true })
  const log = path.join(fixture.vmDir, 'vmware.log')
  fs.writeFileSync(log, 'boot\nVMAutomation_Pause: pause = TRUE\n', 'utf8')
  const service = createVmControl(fixture.config, {
    vmrun: async () => ok({ stdout: runningList(fixture.vmx) }),
    credentials: fixture.credentials,
  })
  const paused = await service.listVms()
  assert.equal(paused.data.vms[0].state, 'paused')
  assert.match(paused.summary, /— paused — guestOS ubuntu-64 —/)
  await assert.rejects(service.guestExec('中文 Ubuntu', { command: 'echo hi' }), /is paused.*"unpause"/)
  await assert.rejects(service.transferFile('中文 Ubuntu', {
    direction: 'to_guest', hostPath: path.join(fixture.root, 'x'), guestPath: '/tmp/x',
  }), /is paused.*"unpause"/)
  await assert.rejects(service.screenshot('中文 Ubuntu'), /is paused.*"unpause"/)
  await assert.rejects(service.power('中文 Ubuntu', 'start'), /Use vm_power action "unpause"/)

  fs.writeFileSync(log, 'boot\nVMAutomation_Pause: pause = TRUE\nVMAutomation_Pause: pause = FALSE\n', 'utf8')
  const resumed = await service.listVms()
  assert.equal(resumed.data.vms[0].state, 'running')
})

test('resolves an absolute .vmx path outside configured roots', async (t) => {
  const fixture = makeFixture(t)
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-vm-control-outside-'))
  t.after(() => fs.rmSync(outsideDir, { recursive: true, force: true }))
  const outside = path.join(outsideDir, 'outside.vmx')
  fs.writeFileSync(outside, 'displayName = "Outside"\r\nguestOS = "debian-64"\r\n', 'utf8')
  const service = createVmControl(fixture.config, {
    vmrun: async () => ok({ stdout: 'Total running VMs: 0\r\n' }),
    credentials: fixture.credentials,
  })
  const resolved = await service.resolveVm(outside)
  assert.equal(resolved.name, 'Outside')
  assert.equal(resolved.state, 'stopped')
  await assert.rejects(service.resolveVm(path.join(outsideDir, 'absent.vmx')), /VM path not found/)
})

test('maps power actions to vmrun and defaults to headless start', async (t) => {
  const fixture = makeFixture(t)
  const calls = []
  const runner = async (args) => {
    calls.push([...args])
    if (args[0] === 'list') return ok({ stdout: 'Total running VMs: 0\r\n' })
    return ok()
  }
  const service = createVmControl(fixture.config, { vmrun: runner, credentials: fixture.credentials })
  const started = await service.power('中文 Ubuntu', 'start')
  assert.match(started.summary, /headlessly/)
  assert.deepEqual(calls.at(-1), ['start', fixture.vmx, 'nogui'])

  await service.power('中文 Ubuntu', 'start', { gui: true })
  assert.deepEqual(calls.at(-1), ['start', fixture.vmx, 'gui'])

  await service.power('中文 Ubuntu', 'shutdown')
  assert.deepEqual(calls.at(-1), ['stop', fixture.vmx, 'soft'])
  await service.power('中文 Ubuntu', 'power_off')
  assert.deepEqual(calls.at(-1), ['stop', fixture.vmx, 'hard'])
  await service.power('中文 Ubuntu', 'reset')
  assert.deepEqual(calls.at(-1), ['reset', fixture.vmx, 'hard'])
  await service.power('中文 Ubuntu', 'pause')
  assert.deepEqual(calls.at(-1), ['pause', fixture.vmx])
  await service.power('中文 Ubuntu', 'unpause')
  assert.deepEqual(calls.at(-1), ['unpause', fixture.vmx])
  await service.power('中文 Ubuntu', 'suspend')
  assert.deepEqual(calls.at(-1), ['suspend', fixture.vmx])

  await assert.rejects(service.power('中文 Ubuntu', 'shutdown', { gui: true }), /only valid with action "start"/)
})

test('does not start a VM that is already running', async (t) => {
  const fixture = makeFixture(t, { running: true })
  const calls = []
  const runner = async (args) => {
    calls.push([...args])
    return ok({ stdout: runningList(fixture.vmx) })
  }
  const service = createVmControl(fixture.config, { vmrun: runner, credentials: fixture.credentials })
  const result = await service.power('中文 Ubuntu', 'start')
  assert.match(result.summary, /already running/)
  assert.equal(result.data.alreadyRunning, true)
  assert.deepEqual(calls, [['list']])
})

test('surfaces vmrun failures without exposing the guest password', async (t) => {
  const fixture = makeFixture(t)
  const service = createVmControl(fixture.config, {
    vmrun: async (args) => {
      if (args[0] === 'list') return ok({ stdout: 'Total running VMs: 0\r\n' })
      return fail({ stderr: 'denied', stdout: 'raw output' })
    },
    credentials: fixture.credentials,
  })
  await assert.rejects(service.power('中文 Ubuntu', 'start'), (error) => {
    assert.match(error.message, /exit code 1/)
    assert.match(error.message, /denied/)
    assert.match(error.message, /raw output/)
    assert.ok(!error.message.includes(PASS))
    return true
  })
})

test('creates, lists, reverts, and deletes snapshots', async (t) => {
  const fixture = makeFixture(t)
  const calls = []
  const runner = async (args) => {
    calls.push([...args])
    if (args[0] === 'list') return ok({ stdout: 'Total running VMs: 0\r\n' })
    if (args[0] === 'listSnapshots') {
      return ok({ stdout: 'Total snapshots: 2\r\nbefore test\r\nclean install\r\n' })
    }
    return ok({ stdout: 'done' })
  }
  const service = createVmControl(fixture.config, { vmrun: runner, credentials: fixture.credentials })
  const listed = await service.snapshot('中文 Ubuntu', 'list')
  assert.deepEqual(listed.data.snapshots, ['before test', 'clean install'])
  assert.match(listed.summary, /before test/)
  assert.deepEqual(calls.at(-1), ['listSnapshots', fixture.vmx])

  const created = await service.snapshot('中文 Ubuntu', 'create', { name: 'before test' })
  assert.match(created.summary, /Created snapshot/)
  assert.deepEqual(calls.at(-1), ['snapshot', fixture.vmx, 'before test'])

  await service.snapshot('中文 Ubuntu', 'revert', { name: 'before test' })
  assert.deepEqual(calls.at(-1), ['revertToSnapshot', fixture.vmx, 'before test'])
  await service.snapshot('中文 Ubuntu', 'delete', { name: 'before test' })
  assert.deepEqual(calls.at(-1), ['deleteSnapshot', fixture.vmx, 'before test'])
  await service.snapshot('中文 Ubuntu', 'delete', { name: 'before test', deleteChildren: true })
  assert.deepEqual(calls.at(-1), ['deleteSnapshot', fixture.vmx, 'before test', 'andDeleteChildren'])

  await assert.rejects(service.snapshot('中文 Ubuntu', 'create', { name: '-danger' }), /cannot start with/)
  await assert.rejects(service.snapshot('中文 Ubuntu', 'create', { name: ' ' }), /snapshot name is required/)
})

test('runs a guest command, captures files, and cleans up guest temp files', async (t) => {
  const fixture = makeFixture(t, { running: true })
  const calls = []
  const state = {
    script: '',
    interpreter: '',
    stdout: 'hello guest\n',
    stderr: 'be careful\n',
    exitCode: 7,
  }
  const service = createVmControl(fixture.config, {
    vmrun: guestRunner(fixture.vmx, calls, state),
    credentials: fixture.credentials,
  })
  const result = await service.guestExec('中文 Ubuntu', {
    command: 'echo hello guest; echo be careful >&2; exit 7',
    cwd: "/home/用户's folder",
  })
  assert.equal(result.data.exitCode, 7)
  assert.equal(result.data.stdout, 'hello guest\n')
  assert.equal(result.data.stderr, 'be careful\n')
  assert.equal(result.data.shell, 'sh')
  assert.equal(state.interpreter, '/bin/sh')
  assert.match(result.summary, /exited with code 7/)
  assert.match(result.summary, /hello guest/)
  assert.match(result.summary, /be careful/)
  assert.ok(state.script.includes(`cd -- '/home/用户'\\''s folder'`))
  assert.ok(state.script.includes('echo hello guest; echo be careful >&2; exit 7'))
  assert.ok(!JSON.stringify(result).includes(PASS))

  const scriptCall = calls.find((args) => args.includes('runScriptInGuest'))
  assert.ok(scriptCall.includes('-gu'))
  assert.equal(scriptCall[scriptCall.indexOf('-gu') + 1], 'ubuntu')
  assert.equal(scriptCall[scriptCall.indexOf('-gp') + 1], PASS)
  assert.equal(scriptCall[0], '-gu')
  const copyCalls = calls.filter((args) => args.includes('CopyFileFromGuestToHost'))
  assert.equal(copyCalls.length, 3)
  const cleanupCalls = calls.filter((args) => args.includes('deleteFileInGuest'))
  assert.equal(cleanupCalls.length, 3)
  assert.ok(cleanupCalls.every((args) => args.at(-1).startsWith('/tmp/dshvm-')))
})

test('guest command requires a running VM, configured user, and resolved credential ref', async (t) => {
  const fixture = makeFixture(t)
  const calls = []
  const stopped = createVmControl(fixture.config, {
    vmrun: async (args) => {
      calls.push([...args])
      return ok({ stdout: 'Total running VMs: 0\r\n' })
    },
    credentials: fixture.credentials,
  })
  await assert.rejects(stopped.guestExec('中文 Ubuntu', { command: 'true' }), /is not running/)
  assert.equal(calls.some((args) => args.includes('runScriptInGuest')), false)

  const noUserFixture = makeFixture(t, { running: true })
  const noUser = createVmControl({ ...noUserFixture.config, guestUser: '' }, {
    vmrun: async () => ok({ stdout: runningList(noUserFixture.vmx) }),
    credentials: fixture.credentials,
  })
  await assert.rejects(noUser.guestExec('中文 Ubuntu', { command: 'true' }), /Guest credentials are not configured/)

  const missingRef = createVmControl({ ...noUserFixture.config, guestPasswordRef: 'MISSING_REF' }, {
    vmrun: async () => ok({ stdout: runningList(noUserFixture.vmx) }),
    credentials: fixture.credentials,
  })
  await assert.rejects(missingRef.guestExec('中文 Ubuntu', { command: 'true' }), /credential "MISSING_REF" is not set/)
  await assert.rejects(noUser.guestExec('中文 Ubuntu', { command: '   ' }), /non-empty string/)
})

test('guestAccounts override global credentials by VM name', async (t) => {
  const fixture = makeFixture(t, { running: true })
  const calls = []
  const state = { script: '', interpreter: '', stdout: 'ok', stderr: '', exitCode: 0 }
  const credentials = {
    async resolve(ref) {
      if (ref === 'VM_SPECIAL') return { value: 'special-pass' }
      return undefined
    },
  }
  const service = createVmControl({
    ...fixture.config,
    guestUser: '',
    guestAccounts: {
      '中文 Ubuntu': { user: 'special-user', passwordRef: 'VM_SPECIAL' },
    },
  }, { vmrun: guestRunner(fixture.vmx, calls, state), credentials })
  const result = await service.guestExec('中文 Ubuntu', { command: 'true', shell: 'bash' })
  assert.equal(result.data.exitCode, 0)
  assert.equal(state.interpreter, '/bin/bash')
  const scriptCall = calls.find((args) => args.includes('runScriptInGuest'))
  assert.equal(scriptCall[scriptCall.indexOf('-gu') + 1], 'special-user')
  assert.equal(scriptCall[scriptCall.indexOf('-gp') + 1], 'special-pass')
})

test('rejects mismatched shell and parses a timed-out guest command', async (t) => {
  const fixture = makeFixture(t, { running: true })
  const service = createVmControl(fixture.config, {
    vmrun: guestRunner(fixture.vmx, [], { script: '', interpreter: '', stdout: 'x', stderr: '', exitCode: 0 }),
    credentials: fixture.credentials,
  })
  await assert.rejects(service.guestExec('中文 Ubuntu', { command: 'true', shell: 'cmd' }), /Linux guest/)

  const timed = createVmControl(fixture.config, {
    vmrun: async (args) => {
      if (args[0] === 'list') return ok({ stdout: runningList(fixture.vmx) })
      return ok({ ok: false, code: null, timedOut: true, timeoutMs: 30_000 })
    },
    credentials: fixture.credentials,
  })
  await assert.rejects(timed.guestExec('中文 Ubuntu', { command: 'sleep 60' }), /timed out after 30 seconds/)
})

test('transfers files in both directions and validates host/guest paths', async (t) => {
  const fixture = makeFixture(t, { running: true })
  const calls = []
  const runner = async (args) => {
    calls.push([...args])
    if (args[0] === 'list') return ok({ stdout: runningList(fixture.vmx) })
    if (args.includes('CopyFileFromHostToGuest')) return ok()
    if (args.includes('CopyFileFromGuestToHost')) {
      fs.writeFileSync(args.at(-1), 'copied from guest')
      return ok()
    }
    throw new Error(`unexpected vmrun args: ${JSON.stringify(args)}`)
  }
  const service = createVmControl(fixture.config, { vmrun: runner, credentials: fixture.credentials })
  const source = path.join(fixture.root, 'upload.txt')
  fs.writeFileSync(source, 'upload me')
  const upload = await service.transferFile('中文 Ubuntu', {
    direction: 'to_guest', hostPath: source, guestPath: '/tmp/upload.txt',
  })
  assert.match(upload.summary, /Copied host file/)
  // The vmrun argument order is: auth args, command, vmx, host path, guest path.
  assert.deepEqual(calls.at(-1).slice(-4), ['CopyFileFromHostToGuest', fixture.vmx, source, '/tmp/upload.txt'])

  const destination = path.join(fixture.root, 'new-dir', 'download.bin')
  const download = await service.transferFile('中文 Ubuntu', {
    direction: 'from_guest', hostPath: destination, guestPath: '/home/ubuntu/result.bin',
  })
  assert.equal(fs.readFileSync(destination, 'utf8'), 'copied from guest')
  assert.match(download.summary, /Copied guest file/)
  assert.deepEqual(calls.at(-1).slice(-4), ['CopyFileFromGuestToHost', fixture.vmx, '/home/ubuntu/result.bin', destination])
  assert.equal(download.data.bytes, Buffer.byteLength('copied from guest'))

  await assert.rejects(service.transferFile('中文 Ubuntu', {
    direction: 'to_guest', hostPath: 'relative.txt', guestPath: '/tmp/x',
  }), /hostPath must be an absolute/)
  await assert.rejects(service.transferFile('中文 Ubuntu', {
    direction: 'to_guest', hostPath: source, guestPath: 'tmp/x',
  }), /guestPath must be an absolute/)
  await assert.rejects(service.transferFile('中文 Ubuntu', {
    direction: 'to_guest', hostPath: path.join(fixture.root, 'missing.txt'), guestPath: '/tmp/x',
  }), /host file not found/)
})

test('captures a screenshot into the configured directory', async (t) => {
  const fixture = makeFixture(t, { running: true })
  const calls = []
  const runner = async (args) => {
    calls.push([...args])
    if (args[0] === 'list') return ok({ stdout: runningList(fixture.vmx) })
    if (args.includes('captureScreen')) {
      fs.writeFileSync(args.at(-1), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
      return ok()
    }
    throw new Error(`unexpected vmrun args: ${JSON.stringify(args)}`)
  }
  const service = createVmControl(fixture.config, { vmrun: runner, credentials: fixture.credentials })
  const result = await service.screenshot('中文 Ubuntu')
  assert.equal(result.data.bytes, 8)
  assert.equal(path.dirname(result.data.path), fixture.config.screenshotDir)
  assert.ok(fs.existsSync(result.data.path))
  assert.match(result.summary, /Use read_image to inspect it/)
  assert.deepEqual(calls.at(-1).slice(0, 3), ['-gu', 'ubuntu', '-gp'])
  assert.deepEqual(calls.at(-1).slice(-3), ['captureScreen', fixture.vmx, result.data.path])
})

test('builds POSIX and cmd scripts with safe quoting and status capture', () => {
  const posix = buildGuestScript({
    shell: 'sh', command: 'printf hi', cwd: "/tmp/a'b",
    outPath: '/tmp/x.out', errPath: '/tmp/x.err', rcPath: '/tmp/x.rc',
  })
  assert.match(posix, /cd -- '\/tmp\/a'\\''b'/)
  assert.match(posix, /^\($/m)
  assert.match(posix, /^printf hi$/m)
  assert.match(posix, /\$__dsh_vm_rc/)
  assert.match(posix, /printf '%s' "\$__dsh_vm_rc" >'\/tmp\/x\.rc'/)
  assert.match(posix, /^exit 0$/m)

  const cmd = buildGuestScript({
    shell: 'cmd', command: 'dir /b', cwd: 'C:\\work',
    outPath: 'C:\\Windows\\Temp\\x.out', errPath: 'C:\\Windows\\Temp\\x.err', rcPath: 'C:\\Windows\\Temp\\x.rc',
  })
  assert.match(cmd, /^@echo off/m)
  assert.match(cmd, /^cd \/d "C:\\work"$/m)
  assert.match(cmd, /^call dir \/b > "C:\\Windows\\Temp\\x\.out" 2> "C:\\Windows\\Temp\\x\.err"$/m)
  assert.match(cmd, /set DSHVM_RC=%ERRORLEVEL%/)
  assert.match(cmd, /> "C:\\Windows\\Temp\\x\.rc" echo %DSHVM_RC%/)
})

test('apply registers six tools as owned effects with model-visible schemas', () => {
  const registered = []
  const effects = []
  const ctx = {
    get(name) {
      return name === 'credentials' ? { resolve: async () => undefined } : undefined
    },
    tools: {
      register(tool) {
        registered.push(tool)
        return () => {}
      },
    },
    effect(fn, label) {
      effects.push(label)
      return fn()
    },
  }
  apply(ctx, { vmRoots: ['D:\\Linux'], vmrunPath: 'Z:\\missing.exe' })
  assert.deepEqual(registered.map((tool) => tool.name), [
    'vm_list', 'vm_power', 'vm_snapshot', 'vm_guest_exec', 'vm_file_transfer', 'vm_screenshot',
  ])
  assert.equal(effects.length, 6)
  for (const tool of registered) {
    assert.equal(tool.host, 'independent')
    assert.equal(typeof tool.description, 'string')
    assert.ok(tool.description.length > 40)
    assert.equal(tool.parameters.type, 'object')
    assert.equal(tool.parameters.additionalProperties, false)
    assert.ok(tool.parameters.required === undefined || Array.isArray(tool.parameters.required))
    assert.equal(typeof tool.output.render, 'function')
    assert.equal(tool.output.schema.type, 'object')
    assert.equal(tool.output.schema.additionalProperties, false)
    assert.deepEqual(tool.output.render({}, { summary: 'hello' }), [{ type: 'text', text: 'hello' }])
  }
  assert.equal(typeof registered[0].isConcurrencySafe, 'function')
  assert.equal(registered[0].isConcurrencySafe({}), true)
  assert.equal(registered[1].isConcurrencySafe, undefined)
  assert.equal(registered[2].isConcurrencySafe({ action: 'list' }), true)
  assert.equal(registered[2].isConcurrencySafe({ action: 'revert' }), false)
})
