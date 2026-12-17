import { compareDrift, driftSummary } from '../src/operations/drift'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { exampleRows, packetLinks, flowReview, parseObservations, timeline, trends, topology } from '../src/operations/observations'
import { canApprove, checkEvidence, readProcedure, reviewCard, sampleProcedure } from '../src/operations/checklist'
import { changeOutcome, runChange, type ChangeEntry } from '../src/operations/changeRun'

const [vpn,fw,nat,first,link,route,second,after] = JSON.parse(exampleRows)
const reply = { ...fw,kind:'return', time:'2026-12-16T12:00:05Z',source:fw.destination,sourcePort:fw.port,
    destination:nat.translatedSource, port:nat.translatedSourcePort }
const rows = (...items: object[]) => {
    const data = parseObservations(JSON.stringify(items))
    assert.deepEqual(data.issues, [])
    return data.rows
}

test('a firewall allow is not a return path, and VRF, tenant, session and ports constrain the evidence', () => {
    const r = rows(fw, nat, {...reply,vrf:'other'}, {...reply,tenant:'other'}, {...reply,session:'two'}, {...reply,port:42})
    const flow = flowReview(r,r[0],10)
    assert.match(flow.reply, /No matching/)
    assert.match(flow.translated,/51234/)
    assert.match(flow.policy[0],/web allow/)
    const valid = rows(nat,fw,reply)
    assert.match(flowReview(valid,valid[1],10).reply, /Matching return record · #3/)
    assert.match(flowReview(valid,valid[1],4).reply, /No matching/)
    assert.throws(() => flowReview(valid,valid[2],4))
})
test('uncertain clocks and duplicate translations stay unresolved', () => {
    for (const others of [[nat,reply,nat],[nat,reply,reply],[nat,{...reply,uncertaintyMs:6000}]]) {
        const data = rows(fw,...others)
        assert.match(flowReview(data,data[0],15).reply, /Ambiguous/)
    }
    const old = rows(fw,nat,{...reply,time:'2026-12-16T11:59:59Z'})
    assert.match(flowReview(old,old[1],60).reply,/No matching/)
})
test('a reused VPN lease changes attribution at an exclusive boundary with a known clock', () => {
    const next = {...vpn,user:'operator-2',time:vpn.end,end:'2026-12-16T14:00:00Z'}
    const r = rows(vpn,next,fw,{...fw,time:vpn.end},{...fw,time:vpn.end,uncertaintyMs:1},
        {...fw,time:next.end},{...fw,time:vpn.end,user:vpn.user})
    const identities = timeline(r).filter(e=>e.kind==='firewall').map(e=>e.attribution)
    assert.match(identities[0],/operator-1/)
    assert.match(identities[1],/operator-2/)
    assert.deepEqual(identities.slice(2),['Ambiguous identity','Ambiguous identity','No matching lease'])
})
test('out-of-order routing and interface counters compare by scope, with resets and overlap withheld', () => {
    const r = rows(second,first,after,route,{...first,vrf:'other'},link)
    assert.match(trends(r).find(row => row.samples.endsWith('→ #1'))!.summary,/crc \+2/)
    assert.match(trends(r).find(row => row.samples.endsWith('→ #3'))!.summary,/routes -2/)
    assert.equal(topology(r)[0].right,'switch · Gi1/0/1')
    for (const [change,label] of [[{crc:920},'crc 0'],[{crc:1},'reset'],[{uncertaintyMs:61000},'overlapping'],[{crc:null},'crc unknown']]) {
        assert.ok(trends(rows(first,{...second,...change}))[1].summary.includes(label))
    }
})
test('preserve original sources, reject truncated quotes and expose unsupported or incomplete rows', () => {
    const csv = 'version,kind,time,tenant,vrf,device,detail\n1,dns,2026-12-16T01:00:00-08:00,t,v,"d,1",ok\n1,dns'
    const parsed = parseObservations(csv)
    assert.equal(parsed.source,csv)
    assert.equal(parsed.rows[0].device,'d,1')
    assert.equal(parsed.rows[0].utc,'2026-12-16T09:00:00.000Z')
    assert.equal(parsed.issues.length,1)
    assert.throws(()=>parseObservations(csv+'",foo'))
    assert.throws(()=>parseObservations(csv+',"'+'oops'))
    for (const delta of [{time:'2026-02-30T10:00:00Z'},{port:65536},{tenant:''},{field:1},{kind:'unknown'},{uncertaintyMs:-1}]) {
        const result = parseObservations(JSON.stringify({...fw,...delta}))
        assert.equal(result.issues.length,1)
        assert.equal(result.rows.length,0)
    }
})
test('a versioned checklist requires evidence, reviewer, valid numeric range and unexpired signoff', () => {
    const plan = readProcedure(sampleProcedure)
    const card = reviewCard(plan,'after','edge',100)
    const [count,service] = card.rows
    for (const n of ['','0x65','Infinity','1e2','1 00']) { assert.equal(checkEvidence(count.check,n,'trace'),'unknown') }
    assert.equal(checkEvidence(count.check,'100',''),'unknown')
    assert.equal(checkEvidence(count.check,'111','trace'),'fail')
    count.value='100'
    service.value='yes'
    service.evidence=count.evidence='review'
    assert.equal(canApprove(card,90),false)
    card.signoff='operator'
    assert.equal(canApprove(card,90),true)
    assert.equal(canApprove(card,100),false)
    for (const bad of [{version:2},{checks:[]},{revision:0},{command:'untrusted'},{checks:plan.checks.slice(1)},{checks:[...plan.checks,plan.checks[0]]}]) {
        assert.throws(()=>readProcedure(JSON.stringify({...plan,...bad})))
    }
})
test('a failed service check prevents the second device despite command success', async () => {
    const sent: string[] = []
    const devices = ['a','b'].map(id=>({id,name:id,command: async line => { sent.push(id+line); return 'healthy' }}))
    for (const before of [false,true]) {
        sent.length = 0
        const record: ChangeEntry[] = []
        const stored: string[] = []
        const done = await runChange(devices,['step'],'show ha','healthy',record,async()=>before,undefined,
            async e=>{stored.push(e.state)}, async e=>{stored.push(e.state)},async()=>false)
        assert.equal(done,false)
        assert.deepEqual(sent,before ? ['ashow ha','astep','ashow ha'] : ['ashow ha'])
        if (before) {
            assert.match(changeOutcome('a',record,true,false),/Failed/)
            assert.deepEqual(stored.slice(-2),['pending','failed'])
        }
    }
})
test('interrupted service validation records an unknown result and stops the run', async () => {
    const events: ChangeEntry[] = []
    const device = {id:'a',name:'a',command:async()=> 'healthy'}
    await assert.rejects(runChange([device],['step'],'show ha','healthy',events,async()=>true,undefined,
        undefined,undefined,async()=>{throw Error('locked')}),/locked/)
    assert.match(changeOutcome('a',events,true,false),/Unknown/)
})

test('capture candidates need a matching directional tuple and overlapping interval', () => {
    const packets = { interface:'i0',protocol:'TCP', source:reply.source,destination:reply.destination,sourcePort:reply.sourcePort,
        destinationPort:reply.port,first:reply.time,last:reply.time,frames:1,bytes:50,vlan:'',reverseSeen:false }
    const table = rows(fw,nat)
    assert.deepEqual(packetLinks(table,table[0],60,[packets,{...packets,first:null},{...packets,destinationPort:1}]),[packets])
    assert.deepEqual(packetLinks(table,table[0],2,[packets]),[])
})
test('intent labels are explicit and bounded to the exact comparison', () => {
    const report = compareDrift('ip route 10.0.0.0 255.0.0.0 192.0.2.1','ip route 10.0.0.0 255.0.0.0 192.0.2.2')
    assert.match(driftSummary(report,'1'),/Operator marked intended/)
    assert.match(driftSummary(report,'1'),/Review required/)
    assert.throws(()=>driftSummary(report,'3'))
})
