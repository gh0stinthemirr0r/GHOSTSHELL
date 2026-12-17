import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Subject } from 'rxjs'
import { freezeTargets, writeReviewed } from '../src/reviewTargets'
import { runChange } from '../src/operations/changeRun'
import { bindDevice, deviceRows, parsePrompt } from '../src/operations/deviceCli'
import { fetchInventory, mergeInventory } from '../src/operations/inventory'
import { caseReceipt, configurationDiff, describePcap } from '../src/operations/caseEvidence'
import { captureLinux } from '../src/operations/remoteCapture'
import { explainPath, investigate, routeProbe, validateDestination } from '../src/operations/pathInvestigation'
import { contextualCommand } from '../src/operations/contextProbe'
import { createServer } from 'node:net'
import { once } from 'node:events'

function router (name: string, failure = '') {
    const output = new Subject<string>(), closed = new Subject<void>()
    const writes: string[] = []
    const session = { open: true, output$: output.asObservable(), closed$: closed.asObservable() }
    const prompt = name + '#'
    const terminal = {
        title: name, profile: { id: name, name, options: { host: name + '.lab' } }, session,
        frontend: { xterm: { buffer: { active: { baseY: 0, cursorY: 0, getLine: () => ({ translateToString: () => prompt }) } } } },
        sendInput: (text: string) => {
            const command = text.trim()
            writes.push(command)
            if (failure === 'disconnect' && command === 'description changed') {
                session.open = false
                closed.next()
                return
            }
            const health = failure === 'peer down' && writes.includes('description changed') ? 'Idle' : 'Established'
            output.next(command + '\r\n' + (command.startsWith('show') ? health + '\r\n' : '') + prompt)
        },
    }
    return { terminal, writes }
}

test('operator pilot freezes two routers, halts on failed health and leaves the second untouched', async () => {
    const standby = router('edge-standby', 'peer down'), active = router('edge-active')
    const entries = []
    const targets = [standby, active].map(r => bindDevice(r.terminal as any))
    assert.equal(await runChange(targets, ['description changed'], 'show ip bgp summary', 'Established', entries, async () => true), false)
    assert.deepEqual(entries.map(e => [e.phase,e.state]), [['precheck','accepted'],['change','accepted'],['postcheck','failed']])
    assert.deepEqual(active.writes, [])
    assert.match(entries[2].output, /Idle/)
    assert.equal(caseReceipt('CHG-TEST', entries).steps.length, 3)
    assert.doesNotMatch(JSON.stringify(caseReceipt('CHG-TEST', entries)), /description changed|show ip bgp|Established|Idle/)
})

test('operator pilot requires reconciliation after a disconnect and cannot replay the same record', async () => {
    const standby = router('junos', 'disconnect'), active = router('other'), entries = []
    const targets = [standby, active].map(r => bindDevice(r.terminal as any))
    const run = () => runChange(targets, ['description changed'], 'show status', 'Established', entries, async () => true)
    assert.equal(await run(), false)
    assert.equal(entries.at(-1).state, 'unknown')
    await assert.rejects(run(), /Reconcile/)
    assert.equal(standby.writes.filter(c => c === 'description changed').length, 1)
    assert.deepEqual(active.writes, [])
})

test('reviewed broadcast rejects a replaced session even when the pane remains', () => {
    const device = router('original')
    const [target] = freezeTargets([device.terminal])
    device.terminal.session = { ...device.terminal.session }
    assert.throws(() => writeReviewed(target, 'reload\r'), /changed session/)
    assert.deepEqual(device.writes, [])
})

test('NetBox respects pagination origin and keeps duplicate device names distinct across refreshes', async () => {
    const origin = 'https://inventory.invalid'
    const record = (id, name, tenant) => ({ id, name, tenant:{name:tenant}, primary_ip:{address:'192.0.2.10/24'}, custom_fields:{environment:'production'} })
    const result = await fetchInventory(origin, 'token', new AbortController().signal, async (_url, init) => {
        assert.equal(init?.redirect, 'error')
        return new Response(JSON.stringify({ results: [record(1,'edge','A'),record(2,'edge','B')], next:null }))
    })
    const saved = mergeInventory([], origin, result.devices)
    saved[0].name = 'personal alias'
    saved[0].options.user = 'my-user'
    const updated = mergeInventory(saved, origin, [{...result.devices[0],name:'renamed',address:'2001:db8::2'}])
    assert.equal(updated[0].name,'personal alias')
    assert.equal(updated[0].options?.user,'my-user')
    assert.equal(updated[0].options?.host,'2001:db8::2')
    assert.equal(updated[1].inventory?.retired,true)
    assert.notEqual(saved[0].id, saved[1].id)
    let calls = 0
    await assert.rejects(fetchInventory(origin,'secret',new AbortController().signal, async () => {
        calls++
        return new Response(JSON.stringify({ results: [], next: 'https://wrong.invalid/api/dcim/devices/' }))
    }), /pagination/)
    assert.equal(calls,1)
})

test('ordered ACL changes and device prompt modes remain visible', () => {
    const group = 'ip access-list extended TEST\n'
    assert.equal(configurationDiff(group+' permit tcp any any\n deny ip any any', group+' deny ip any any\n permit tcp any any').length,1)
    assert.equal(parsePrompt('edge(config-if)#')?.mode,'(config-if)')
    assert.equal(parsePrompt('user@mx>')?.mode,'operational')
    assert.equal(parsePrompt('some unrecognized output'),null)
    assert.throws(() => validateDestination('host$(id)',443))
})

test('capture byte limit closes the remote channel and preserves complete PCAP packets', async () => {
    const data = Buffer.alloc(70000)
    data.writeUInt32LE(0xa1b2c3d4,0); data.writeUInt16LE(2,4); data.writeUInt32LE(65535,16); data.writeUInt32LE(1,20)
    data.writeUInt32LE(100,32); data.writeUInt32LE(100,36)
    const second = 24 + 16 + 100
    data.writeUInt32LE(65535,second+8); data.writeUInt32LE(65535,second+12)
    const output = new Subject<Uint8Array>()
    let closed = false
    const channel = { data$:output,extendedData$:new Subject(),closed$:new Subject(),close:async () => { closed = true },
        requestExec:async (cmd:string) => { assert.match(cmd,/timeout -k 2 10 tcpdump/); output.next(data) } }
    const ssh = { openSessionChannel:async () => 1, activateChannel:async () => channel }
    const bytes = await captureLinux(ssh,{ iface:'eth0', peer:'127.0.0.1',port:22,seconds:10,bytes:65536 },new AbortController().signal)
    assert.equal(bytes.length,second)
    assert.equal(describePcap(bytes).frames,1)
    assert.equal(closed,true)
    assert.throws(() => describePcap(bytes.subarray(0,bytes.length-1)), /length/)
})

test('Junos confirmed commit requires a healthy postcheck and the current ticket before confirmation', async () => {
    for (const fault of ['none','health','other commit']) {
        const writes: string[] = []
        const device = {
            name: 'pilot@mx', id: 'mx', initialMode: 'operational', mode: 'operational',
            async command (cmd: string) {
                writes.push(cmd)
                switch (cmd) {
                    case 'show bgp summary': return 'Established'
                    case 'show system commit': return '0 2026-11-13 07:15:00 by lab via cli'
                    case 'configure private': this.mode = 'configuration'; return 'Entering configuration mode'
                    case 'commit confirmed 5 comment "TICKET-001"': return 'commit confirmed will be automatically rolled back in 5 minutes\ncommit complete'
                    case 'run show bgp summary': return fault === 'health' ? 'Idle' : 'Established'
                    case 'run show system commit detail': return '0 2026-11-13 15:52:00 by lab via cli commit confirmed, rollback in 4mins\n' +
                        (fault === 'other commit' ? 'OTHER\n1 2026-11-13 07:15:00 by lab via cli\n' : '') + 'TICKET-001'
                    case 'commit check': return 'configuration check succeeds'
                    case 'exit': this.mode = 'operational'; return ''
                    default: return ''
                }
            },
        }
        const success = await runChange([device], ['set interfaces lo0 description lab'], 'show bgp summary', 'Established', [], async () => true, {minutes:5,ticket:'TICKET-001'})
        assert.equal(success, fault === 'none')
        assert.equal(writes.includes('commit check'),success)
    }
})

test('context actions distinguish address family, VRF, MAC and interface and reject control syntax', () => {
    assert.equal(contextualCommand('2001:db8::2','IOS XE','testvrf'),'show ipv6 route vrf testvrf 2001:db8::2')
    assert.equal(contextualCommand('192.0.2.2','Junos','tenant1'),'show route table tenant1.inet.0 192.0.2.2 exact')
    assert.equal(contextualCommand('00:10:22:33:44:55','IOS XE'),'show mac address-table address 0010.2233.4455')
    assert.equal(contextualCommand('ge-0/0/4.10','Junos'),'show interfaces ge-0/0/4.10 extensive')
    assert.equal(contextualCommand('ge-0/0/4 | save','Junos'),null)
    assert.equal(contextualCommand('fe80::1%nasty','Junos'),null)
    assert.throws(() => validateDestination('fe80::1%eth0',443))
})

test('interface, BGP, HA and error rows retain their original output for both network operating systems', () => {
    const rows: [string,string][] = [
        ['Interfaces','GigabitEthernet1   192.0.2.2      YES manual up     up'],
        ['Interfaces','ge-0/0/0.0    up    up    inet    192.0.2.2/31'],
        ['BGP','192.0.2.2     4    65001      54      51     11   0   0 00:18:44  42'],
        ['BGP','2001:db8::5       65002    15290      15344     0      18 4d18h Establ'],
        ['HA','my state = 13 -ACTIVE'], ['HA','node1   100   secondary   no   no   None'],
        ['Counters','Gi1/0/2     0        0        7       0       0'], ['Counters','Input errors: 0, Drops: 0, Framing errors: 0'],
    ]
    for (const [kind,value] of rows) { assert.deepEqual(deviceRows(kind,value), [value]) }
    assert.deepEqual(deviceRows('Interfaces','device output not recognized'),[])
    assert.deepEqual(caseReceipt('X',[],{device:'router',time:'t',raw:'synthetic-password'},[]).snapshots.length,1)
    assert.doesNotMatch(JSON.stringify(caseReceipt('X',[],{device:'router',time:'t',raw:'synthetic-password'})),/synthetic-password/)
})

test('workstation TCP and separate bastion resolution preserve per-vantage evidence', async () => {
    const server = createServer(socket => socket.destroy())
    server.listen(0,'127.0.0.1')
    await once(server,'listening')
    try {
        const port = (server.address() as {port:number}).port
        const commands: string[] = []
        const vantage = { name:'test bastion', command:async (cmd: string) => {
            commands.push(cmd)
            if (cmd.includes('getent')) { return '2001:db8::99 STREAM' }
            if (cmd.includes('nc -w')) { throw new Error('Timed out') }
            return 'test route'
        } }
        const rows = await investigate('127.0.0.1',port,false,vantage,'operations')
        assert.equal(rows.find(r => r.vantage === 'Workstation' && r.test === 'TCP')?.output,'TCP connection established')
        assert.equal(rows.find(r => r.vantage === 'Workstation' && r.test === 'TCP')?.peer, '127.0.0.1')
        assert.equal(rows.find(r => r.vantage === 'Workstation' && r.test === 'TCP')?.source, '127.0.0.1')
        assert.equal(rows.find(r => r.vantage.includes('operations') && r.test === 'Address resolution')?.output,'2001:db8::99')
        assert.match(rows.find(r => r.vantage.includes('operations') && r.test === 'TCP')!.output,/Unresolved/)
        assert.ok(rows.every(row => Number.isFinite(Date.parse(row.time))))
        assert.ok(commands.every(cmd => cmd.includes('operations')))
        const interpretation = explainPath(rows,'127.0.0.1')
        assert.ok(interpretation.some(text => text.includes('differ by vantage')))
        assert.ok(interpretation.some(text => text.includes('TCP connected')))
    } finally { await new Promise<void>((resolve,reject) => server.close(err => err ? reject(err) : resolve())) }
})

test('route diagnostics select the host OS and address family and classify TLS failure separately', () => {
    assert.match(routeProbe('win32','2001:db8::1')![1].at(-1)!,/Find-NetRoute -RemoteIPAddress '2001:db8::1'/)
    assert.deepEqual(routeProbe('linux','192.0.2.1'),['ip',['-4','route','get','192.0.2.1']])
    assert.deepEqual(routeProbe('linux','2001:db8::1'),['ip',['-6','route','get','2001:db8::1']])
    for (const os of ['darwin','freebsd','openbsd'] as const) { assert.deepEqual(routeProbe(os,'::1'),['route',['-n','get','-inet6','::1']]) }
    assert.equal(routeProbe('aix','192.0.2.1'),null)
    assert.equal(routeProbe('win32',"1.2.3.4';pwd"),null)
    const rows = ['Address resolution','TCP','TLS'].map((test, i) => ({vantage:'A',test,time:'t',status:i === 2 ? 'unresolved' as const : 'observed' as const,output:i === 0 ? '::1' : ''}))
    assert.match(explainPath(rows,'localhost').join(' '), /TCP connected, then TLS/)
})

test('reviewed macros, snippets and scripts cannot send into a read-only or re-armed pane', () => {
    const device = router('test')
    const terminal = Object.assign(device.terminal, { inputEpoch: 0, inputBlocked: false })
    const [target] = freezeTargets([terminal])
    terminal.inputBlocked = true
    assert.throws(() => freezeTargets([terminal]), /read-only/)
    assert.throws(() => writeReviewed(target, 'show version\r'), /blocked/)
    terminal.inputBlocked = false
    terminal.inputEpoch++
    assert.throws(() => writeReviewed(target, 'show version\r'), /changed/)
    assert.deepEqual(device.writes, [])
})
