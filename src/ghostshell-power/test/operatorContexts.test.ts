import * as fields from '../src/operations/fieldChecks'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'
import { Subject } from 'rxjs'
import * as cli from '../src/operations/deviceCli'
import * as context from '../src/operations/contextProbe'
import * as access from '../../ghostshell-core/src/managedAccess'
import * as changes from '../src/operations/changeRun'

// Drive the actual Angular action methods headlessly. The tab, network connection,
// persisted configuration and menu window are replaced at their I/O boundaries.
class Terminal {}
const core = { ...access, BaseTabComponent:class {
    destroyed$ = new Subject()
    setTitle () {}
    subscribeUntilDestroyed (event, handler) { event.subscribe(handler) }
}, CommandProvider:class {}, HotkeyProvider:class {}, TabContextMenuItemProvider:class {} }
function component (path: string, deps = {}) {
    const source = readFileSync(new URL(path,import.meta.url),'utf8')
    const module = ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2020,experimentalDecorators:true}})
    const exports = {}
    const modules = {'@angular/core':{Component:() => () => {},Input:() => () => {},Injectable:() => () => {}},
        'ghostshell-core':core,'ghostshell-terminal':{BaseTerminalTabComponent:Terminal},...deps}
    new Function('exports','require',module.outputText)(exports, name => modules[name] || {})
    return exports as any
}
const {OperationsTabComponent: Operations} = component('../src/operations/operationsTab.component.ts',{'../logging/timedReplay':{TimedReplay:class {stop () {}}},'./fieldChecks':fields,'./deviceCli':cli,'./contextProbe':context,'./changeRun':changes})
const {PowerContextMenu: ContextMenu} = component('../src/commands.ts',{'./operations/contextProbe':context,'./operations/operationsTab.component':{OperationsTabComponent:Operations}})

function terminal (tenant: string, id: string) {
    const output = new Subject<string>()
    const writes: string[] = []
    const ip = '2001:db8::99'
    const t = Object.assign(new Terminal(),{title:'edge',profile:{id:'profile-'+id,type:'ssh',name:'edge',options:{host:ip,user:'lab'},inventory:{
        id,name:'edge',address:ip,tenant,site:'A',vrf:'mgmt',environment:'dev',retired:false,
    }},session:{open:true,output$:output,closed$:new Subject<void>()}, connectionChain:[] as any[],
    frontend:{getSelection:() => ip,xterm:{buffer:{active:{baseY:0,cursorY:0,getLine:() => ({translateToString:() => 'edge#'})}}}},
    sendInput:(text: string) => { writes.push(text); output.next(text.trim()+'\r\nroute via '+tenant+'\r\nedge#') }})
    return {t,writes}
}

function hop (host: string, kex: string, observedAt: string) {
    return {profile:{options:{host}},security:{observedAt,reported:true,state:kex.startsWith('mlkem') ? 'post-quantum' : 'classical',
        hostTrust:'pinned',userAuthentication:'publickey',hostKeyType:'ssh-ed25519',
        negotiated:{kex,hostKey:'ssh-ed25519',cipherClientToServer:'aes256-gcm',cipherServerToClient:'aes256-gcm'}}}
}

test('fresh observation replaces the weak jump and an uncontacted device remains unobserved', async () => {
    const a = terminal('tenant-A','a').t, b = terminal('tenant-B','b').t
    b.profile.name = 'never-contacted'
    const earlier = '2026-01-01T00:00:00Z', later = '2026-01-02T00:00:00Z'
    a.connectionChain = [hop('edge','mlkem768x25519-sha256',earlier),hop('old-jump','curve25519-sha256',earlier)]
    const cfg = {store:{profiles:[a.profile,b.profile],power:{operations:{observations:[] as any[], exceptions:{}}}},save:async () => {}}
    const panel = Object.assign(Object.create(Operations.prototype),{power:{targets:() => [a]},config:cfg,ticket:'T'})
    await panel.observeFleet()
    assert.equal(panel.error,'')
    assert.deepEqual(cfg.store.power.operations.observations[0].hops.map(h => h.exchangeState),['post-quantum','classical'])
    a.connectionChain = [hop('edge','mlkem768x25519-sha256',later),hop('new-jump','mlkem768x25519-sha256',later)]
    await panel.observeFleet()
    const [saved] = cfg.store.power.operations.observations
    assert.equal(cfg.store.power.operations.observations.length,1)
    assert.deepEqual(saved.hops.map(h => [h.host,h.exchangeState,h.handshake]),[['edge','post-quantum',later],['new-jump','post-quantum',later]])
    assert.deepEqual(panel.fleet.missing,['never-contacted'])
})

test('selected IPv6 route and inventory remain in the originating tenant, device and VRF', async () => {
    const left = terminal('A','device-A'), right = terminal('B','device-B')
    const profiles = [right.t.profile,left.t.profile]
    const config = {store:{profiles,power:{operations:{}}}}
    const app = { activeTab:right.t, opened:null as any, openNewTabRaw(params) { this.opened = params } }
    const menu = new ContextMenu({panes:new Map([[left.t,{}],[right.t,{}]])},app)
    const actions = await menu.getItems(left.t)
    async function pick (text: string) {
        const item = actions.find(i => i.label.startsWith(text))
        assert.ok(item)
        await item.click()
        return Object.assign(Object.create(Operations.prototype),{config,teamCatalog:{getCurrent:() => null},family:'IOS XE',ticket:'T'},app.opened.inputs)
    }
    const lookup = await pick('Look up selection')
    assert.deepEqual(lookup.assets.map(p => p.inventory.id),['device-A'])
    const panel = await pick('Inspect selection')
    assert.equal(panel.contextSession,left.t.session)
    assert.equal(panel.contextTenant,'A')
    assert.equal(panel.contextVrf,'mgmt')
    assert.equal(panel.commandPreview,'show ipv6 route vrf mgmt 2001:db8::99')
    await panel.collect()
    assert.equal(panel.error,'')
    assert.deepEqual(left.writes,[panel.commandPreview+'\r'])
    assert.deepEqual(right.writes,[])
    assert.equal(panel.lastCaptureDevice,'device-A')
    assert.equal(panel.lastCapture,'route via A')
    left.t.session = {...left.t.session}
    await panel.collect()
    assert.match(panel.error,/originating session changed/)
    assert.equal(left.writes.length,1)
    assert.equal(right.writes.length,0)
})

test('tab order, an unreported chain and an older surviving session cannot replace a newer observed destination', async () => {
    const fresh = terminal('A','same').t, older = terminal('A','same').t, unknown = terminal('A','same').t
    const day = (i: number) => '2026-01-0' + i + 'T00:00:00Z'
    fresh.connectionChain = [hop('edge','mlkem768x25519-sha256',day(3)),hop('new-jump','mlkem768x25519-sha256',day(2))]
    older.connectionChain = [hop('edge','mlkem768x25519-sha256',day(1)),hop('old-jump','curve25519-sha256',day(4))]
    let tabs = [fresh,older]
    const config = {store:{profiles:[fresh.profile],power:{operations:{observations:[] as any[]}}},save:async () => {}}
    const panel = Object.assign(Object.create(Operations.prototype),{config,power:{targets:() => tabs},ticket:'T'})
    for (const list of [[fresh,older],[older,fresh],[fresh,unknown],[older],[unknown],[]]) {
        tabs = list
        await panel.observeFleet()
        const rows = config.store.power.operations.observations
        assert.equal(rows.length,1)
        assert.equal(rows[0].hops[1].host,'new-jump')
        assert.equal(rows[0].hops[0].handshake,day(3))
    }
})

test('locking operations clears raw buffers, stops work and keeps reconciliation without replay', async () => {
    const locked$ = new Subject<void>()
    let release
    const pending = new Promise(resolve => { release = resolve })
    const panel = new Operations({}, {}, {store:{power:{operations:{}}}}, {}, {startUpload: () => pending}, {
        locked$, isEnabled: () => true, isOpen: () => true, ensureUnlocked: async () => {},
    }, {getCurrent: () => null})
    const fields = { commands:'private', entries:[{phase:'change',state:'pending',output:'private'}],
        pathResults:[{output:'private'}], pathSummary:['private'], lastCapture:'private', caseNotes:'private',
        attachments:[{name:'private'}], ticket:'private', runContext:[{name:'private'}], token:'private', replayText:'private',
        check:'private',expected:'private',lookup:'private',fieldRows:['private'],result:'private' }
    Object.assign(panel,fields)
    const reading = panel.verifyReceipt()
    locked$.next()
    for (const key of Object.keys(fields)) { assert.equal(panel[key].length,0,key) }
    assert.ok(panel.locked && panel.needsReview && panel.request.signal.aborted)
    let reads = 0
    release([{getSize: () => 1, readAll: () => { reads++; throw Error('late data') }}])
    await reading
    assert.equal(reads,0)
    assert.equal(panel.error,'')
    await panel.resumeOperations()
    assert.equal(panel.locked,false)
    assert.equal(panel.entries.length,0)
    await panel.run()
    assert.match(panel.error,/Review the interrupted run/)
    panel.destroyed$.next()
})
