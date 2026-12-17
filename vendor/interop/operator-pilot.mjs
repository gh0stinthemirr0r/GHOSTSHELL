// From src: node --import ./scripts/test-register.mjs ../vendor/interop/operator-pilot.mjs
// Requires Python with Paramiko. The server ports, host key and password exist only for this run.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import { bindDevice } from '../../src/ghostshell-power/src/operations/deviceCli.ts'
import { runChange } from '../../src/ghostshell-power/src/operations/changeRun.ts'
import { caseReceipt } from '../../src/ghostshell-power/src/operations/caseEvidence.ts'

const requireApp = createRequire(new URL('../../src/app/package.json', import.meta.url))
const binding = requireApp('russh')
const { Subject } = requireApp('rxjs')
const server = spawn(process.env.PYTHON || 'python', ['-u', fileURLToPath(new URL('./operator-router.py', import.meta.url))], { windowsHide: true, stdio: ['pipe','pipe','inherit'] })
const lines = createInterface({ input: server.stdout })
const connections = []
const deadline = setTimeout(() => { server.kill(); console.error('Pilot deadline exceeded'); process.exit(1) }, 45000)

try {
    const firstLine = once(lines,'line')
    const stopped = once(server,'exit').then(() => { throw new Error('Router fixture exited') })
    const [line] = await Promise.race([firstLine,stopped])
    const spec = JSON.parse(line)
    async function open (name) {
        const transport = await binding.SshTransport.newSocket('127.0.0.1:' + spec[name])
        const login = await binding.SSHClient.connect(transport, async key => key.fingerprint() === spec.key, { connectionTimeoutSeconds: 5 })
        const client = await login.authenticateWithPassword('pilot', spec.password)
        assert(client instanceof binding.AuthenticatedSSHClient)
        connections.push(client)
        const ch = await client.activateChannel(await client.openSessionChannel())
        const output = new Subject(), close = new Subject()
        const session = { open: true, output$: output, closed$: close }
        const disconnected = () => { session.open = false; close.next() }
        client.disconnect$.subscribe(disconnected)
        ch.closed$.subscribe(disconnected)
        let current = ''
        let ready
        const prompt = new Promise(resolve => { ready = resolve })
        ch.data$.subscribe(data => {
            const chunk = Buffer.from(data).toString()
            current = (current + chunk).replace(/\r/g,'').split('\n').at(-1)
            output.next(chunk)
            if (current === name + '#') { ready() }
        })
        await ch.requestPTY('xterm', {columns: 100, rows: 32, pixWidth: 0, pixHeight: 0})
        await ch.requestShell()
        await prompt
        return bindDevice({ title: name, profile: { id: name, name, options: {host:'127.0.0.1',port:spec[name]} }, session,
            frontend: {xterm: {buffer: {active: {baseY: 0, cursorY: 0, getLine: () => ({translateToString: () => current})}}}},
            sendInput: text => { ch.write(Buffer.from(text)).catch(disconnected) } })
    }
    const active = await open('active')
    const problems = {}
    for (const [name, expectedState] of [['standby','failed'],['interrupted','unknown']]) {
        const first = await open(name)
        const entries = []
        const ticket = 'CHG-PILOT-' + name
        const started = Date.now()
        const run = () => runChange([first,active], ['description TEST-CHANGE'], 'show ip bgp summary', 'Established', entries, async () => true)
        assert.equal(await run(), false)
        assert.equal(entries.at(-1).state, expectedState)
        assert.equal(entries.some(e => e.deviceId === active.id),false)
        await assert.rejects(run(), /Reconcile/)
        const standby = name === 'interrupted' ? await open(name) : first
        assert.equal(await standby.command('show configuration changes'),'applied changes: 1')
        assert.equal(await active.command('show configuration changes'),'applied changes: 0')
        const receipt = caseReceipt(ticket,entries)
        assert.doesNotMatch(JSON.stringify(receipt),/TEST-CHANGE|Established|show ip bgp/)
        problems[name] = {ticket,steps:entries.map(e => e.state),activeChanges:0,canaryChanges:1,reconciledMs:Date.now()-started}
    }
    console.log(JSON.stringify({fixture:'loopback synthetic CLI',server:'Paramiko '+spec.version,client:requireApp('russh/package.json').version,node:process.version,at:new Date().toISOString(),cases:problems},null,2))
} finally {
    for (const client of connections) { await client.disconnect().catch(() => {}) }
    clearTimeout(deadline)
    lines.close()
    server.stdin.end()
    server.kill()
}
