import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { Subject } from 'rxjs'
import ts from 'typescript'
import { allowedGrant, connectionResource } from '../../ghostshell-core/src/managedAccess'
import { ReferenceMode } from '../src/referenceMode'
import { findPasteHazard } from '../src/pasteSafety'

// Load the real main handler and Angular components with synthetic Electron, DOM
// and policy-store boundaries. Inputs and paste callbacks use their production methods.
function load (path: string, modules: Record<string, any>, document = {}) {
    const source = readFileSync(new URL(path, import.meta.url), 'utf8')
    const { outputText } = ts.transpileModule(source, { compilerOptions: {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020, experimentalDecorators: true,
    } })
    const exports = {}
    new Function('exports', 'require', 'document', outputText)(exports, name => modules[name] ?? {}, document)
    return exports as any
}

function fixture (managed = true) {
    const noop = () => undefined
    const decorator = () => noop
    const dom = { createElement: () => ({ style: {} }), querySelector: () => ({ style: {} }), body: { appendChild: noop } }
    const core = {
        BaseTabComponent: class {}, SplitTabComponent: class {}, Platform: { Windows: 'win' }, connectionResource,
        requireManagedAccess: (_action: string, resource: string) => policy ? allowedGrant(policy, 'change', resource) : { source: 'local' },
    }
    const angular = { Injectable: decorator, Component: decorator, Input: decorator, HostBinding: decorator, ViewChild: decorator }
    const animation = { trigger: noop, transition: noop, style: noop, animate: noop }
    const { BaseTerminalTabComponent: Terminal } = load('../src/api/baseTerminalTab.component.ts', {
        '@angular/core': angular, '@angular/animations': animation, 'ghostshell-core': core, '../pasteSafety': { findPasteHazard },
    })
    const delayed: (() => void)[] = []
    const terminals = ['primary', 'second', 'last'].map((id, index) => {
        const tab = Object.assign(Object.create(Terminal.prototype), {
            hasFocus: index === 0, title: id, profile: { type: 'ssh', id, options: { host: id }, inventory: { tenant: 'A' } },
            session: { open: true }, frontend: { input$: new Subject<string>() }, writes: [] as string[],
            sendInput (data: string) { this.writes.push(data) },
            platform: { readClipboard: () => 'first\nsecond', showMessageBox: () => new Promise(resolve => delayed.push(() => resolve({ response: 0 }))) },
            translate: { instant: s => s }, hostApp: { platform: 'linux' }, config: { store: { terminal: { warnOnMultilinePaste: true } } },
        })
        return tab
    })
    // The component has an ordinary, independent primary input subscription.
    const [primary] = terminals
    primary.frontend.input$.subscribe(data => primary.sendInput(data))
    const expir = new Date(Date.now() + 60000).toISOString()
    const enrolled = { version: 1 as const, revision: 1, actor: 'operator', tenant: 'A', issuer: 'org',
        issued: new Date().toISOString(), expires: expir, grants: terminals.map(t => ({ action: 'change', resource: connectionResource(t.profile), expires: expir })) }
    let policy = managed ? enrolled : null
    let policyReads = 0
    const audit: any[][] = []
    const { checkBroadcastAccess } = load('../../app/lib/broadcastAccess.ts', {
        '../../ghostshell-core/src/managedAccess': { allowedGrant, managedPolicy: () => { policyReads++; return policy } },
        './managedAudit': { recordManagedEvent: (...args) => audit.push(args) },
    })
    const { MultifocusService } = load('../src/services/multifocus.service.ts', {
        '@angular/core': angular, 'ghostshell-core': core, '../api/baseTerminalTab.component': { BaseTerminalTabComponent: Terminal },
        '../referenceMode': { ReferenceMode },
        electron: { ipcRenderer: { sendSync (channel: string, ...args) {
            assert.equal(channel, 'managed:check-broadcast')
            try { return checkBroadcastAccess(...args) } catch (error) { return { error: String(error) } }
        } } },
    }, dom)
    const errors: string[][] = []
    const platform = { showMessageBox: async () => ({ response: 0 }) }
    const service = new MultifocusService({}, { hotkey$: new Subject() }, { instant: s => s }, platform, { error: (...args) => errors.push(args) })
    for (const terminal of terminals) { terminal.multifocus = service }
    return { service, primary, terminals, enrolled, platform, delayed, audit, errors, reads: () => policyReads,
        start: () => service.start(primary, terminals), changePolicy: next => { policy = next } }
}

test('managed broadcast checks every target before enabling and before each fan-out', async () => {
    const f = fixture()
    f.platform.showMessageBox = async () => {
        f.enrolled.grants.pop()
        return { response: 0 }
    }
    await f.start()
    f.primary.frontend.input$.next('solo')
    assert.deepEqual(f.terminals.map(t => t.writes), [['solo'], [], []])
    assert.match(f.errors[0][1], /denied/)
    assert.deepEqual(f.audit, [['change', connectionResource(f.terminals[2].profile), 'denied']])
})

test('fresh batch checks see expiry and revocation on the last target without partial sends', async () => {
    for (const expired of [false, true]) {
        const f = fixture()
        await f.start()
        f.primary.frontend.input$.next('allowed')
        assert.equal(f.reads(), 2)
        assert.deepEqual(f.audit, [])
        if (expired) { f.enrolled.grants[2].expires = new Date(0).toISOString() }
        else { f.enrolled.grants.pop() }
        f.primary.frontend.input$.next('primary')
        f.primary.frontend.input$.next('solo')
        assert.deepEqual(f.terminals.map(t => t.writes), [['allowed', 'primary', 'solo'], ['allowed'], ['allowed']])
        assert.deepEqual(f.service.focusedTerminals(f.primary), [f.primary])
        assert.equal(f.errors.length, 1)
        assert.equal(f.audit.length, 1)
    }
})

test('reviewed session, endpoint and inventory changes cancel for focused callbacks', async () => {
    for (const mutate of [
        t => { t.profile.inventory.tenant = 'other' }, t => { t.profile.options.host = 'other' },
        t => { t.session = { open: true } }, t => { t.session.open = false },
    ]) {
        const f = fixture(false)
        await f.start()
        assert.deepEqual(f.service.focusedTerminals(f.primary), f.terminals)
        mutate(f.terminals[2])
        f.service.focusedTerminals(f.primary).forEach(t => t.sendInput('ctrl-c'))
        assert.deepEqual(f.terminals.map(t => t.writes), [['ctrl-c'], [], []])
        assert.match(f.errors[0][1], /session or profile changed/)
    }
})

test('a revoked grant blocks every secondary hotkey callback and preserves other panes', async () => {
    const f = fixture()
    await f.start()
    f.enrolled.grants.pop()
    assert.deepEqual(f.service.focusedTerminals(f.terminals[1]), [f.terminals[1]])
    assert.equal(f.reads(), 1)
    f.service.focusedTerminals(f.primary).forEach(t => t.sendInput('ctrl-c'))
    assert.deepEqual(f.terminals.map(t => t.writes), [['ctrl-c'], [], []])
    assert.deepEqual(f.audit, [['change', connectionResource(f.terminals[2].profile), 'denied']])
})

test('new enrollment, managed identity changes and loss of enrollment stop active broadcasts', async () => {
    for (const mode of ['enroll', 'unenroll', 'switch']) {
        const f = fixture(mode !== 'enroll')
        await f.start()
        f.changePolicy(mode === 'unenroll' ? null : { ...f.enrolled, tenant: mode === 'switch' ? 'B' : 'A' })
        f.primary.frontend.input$.next('solo')
        assert.deepEqual(f.terminals.map(t => t.writes), [['solo'], [], []])
        assert.match(f.errors[0][1], /policy identity changed/)
    }
})

test('secondary paste waits for all prompts and rechecks the exact broadcast before writing', async () => {
    for (const action of ['allow', 'revoke', 'cancel-and-restart']) {
        const f = fixture()
        await f.start()
        const paste = f.service.paste(f.primary)
        await new Promise(resolve => setImmediate(resolve)) // Electron 45 clipboard reads are asynchronous
        assert.equal(f.delayed.length, 3)
        f.delayed[0]()
        f.delayed[1]()
        await new Promise(resolve => setImmediate(resolve))
        assert.deepEqual(f.terminals.map(t => t.writes), [['first\rsecond'], [], []])
        if (action === 'revoke') { f.enrolled.grants.pop() }
        if (action === 'cancel-and-restart') { f.service.cancel(); await f.start() }
        f.delayed[2]()
        await paste
        const secondary = action === 'allow' ? ['first\rsecond'] : []
        assert.deepEqual(f.terminals.map(t => t.writes), [['first\rsecond'], secondary, secondary])
    }
})

test('reference mode cancels current broadcast and prevents reactivation while selecting a writer', async () => {
    const f = fixture(false)
    await f.start()
    f.service.selectWriter(f.primary)
    await f.start()
    f.primary.frontend.input$.next('one')
    assert.deepEqual(f.terminals.map(t => t.writes), [['one'], [], []])
    assert.match(f.errors[0][0], /reference mode/)
    assert.equal(f.primary.inputBlocked, false)
    assert.equal(f.terminals[1].inputBlocked, true)
    assert.equal(f.terminals[2].inputBlocked, true)
    f.service.selectWriter(f.terminals[1])
    assert.equal(f.primary.inputBlocked, true)
    assert.equal(f.terminals[1].inputBlocked, false)
    f.service.reference.exit()
    assert.equal(f.primary.inputBlocked, false)
})

test('reference mode transition expires pending broadcast, paste and script reviews even after exit', async () => {
    const f = fixture(false)
    f.platform.showMessageBox = async () => {
        f.service.selectWriter(f.primary)
        f.service.reference.exit()
        return { response: 0 }
    }
    await f.start()
    f.primary.frontend.input$.next('one')
    assert.deepEqual(f.terminals.map(t => t.writes), [['one'], [], []])
    const paste = f.primary.preparePaste()
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(f.delayed.length, 1)
    f.service.selectWriter(f.terminals[1])
    assert.equal(await f.primary.preparePaste(), undefined)
    f.service.reference.exit()
    f.delayed[0]()
    ;(await paste)?.()
    assert.deepEqual(f.primary.writes, ['one'])
})

test('reference guard blocks ordinary terminal input and sends to one authorized pane only', () => {
    const f = fixture(false)
    for (const t of f.terminals) {
        delete t.sendInput
        t.session.feedFromTerminal = bytes => t.writes.push(bytes.toString())
    }
    f.service.selectWriter(f.terminals[1])
    for (const terminal of f.terminals) { terminal.sendInput('hello') }
    assert.deepEqual(f.terminals.map(t => t.writes), [[], ['hello'], []])
    f.service.reference.invalidate(f.terminals[1])
    for (const terminal of f.terminals) {
        terminal.sendInput(Buffer.from('paused'))
        assert.equal(terminal.referenceStatus, 'paused')
    }
    assert.deepEqual(f.terminals.map(t => t.writes), [[], ['hello'], []])
})

test('a stale reference selection stays paused when the original profile, trust or session returns', () => {
    for (const mutate of [
        t => { t.profile.inventory.tenant = 'other' },
        t => { t.profile.inventory.vrf = 'guest' },
        t => { t.profile.environment = 'prod' },
        t => { t.profile.options.host = 'changed' },
        t => { t.profile.options.jumpHost = 'other' },
        t => { t.session = { open: true } },
        t => { t.session.open = false },
        t => { t.connectionChain[0].authUsername = 'other' },
        t => { t.connectionChain[0].security.fingerprint = 'other' },
        t => { t.connectionChain[0] = { ...t.connectionChain[0] } },
        t => { t.connectionChain[0].open = false },
    ]) {
        const { primary, service, terminals } = fixture(false)
        primary.connectionChain = [{ open: true, profile: primary.profile, security: { fingerprint: 'test' } }]
        service.selectWriter(primary)
        assert.equal(primary.referenceStatus, 'writable')
        mutate(primary)
        assert.equal(primary.inputBlocked, true)
        assert.equal(terminals[1].referenceStatus, 'paused')
        primary.session.open = true
        assert.equal(primary.inputBlocked, true)
        service.selectWriter(terminals[1])
        assert.equal(terminals[1].referenceStatus, 'writable')
        assert.equal(primary.inputBlocked, true)
    }
})
