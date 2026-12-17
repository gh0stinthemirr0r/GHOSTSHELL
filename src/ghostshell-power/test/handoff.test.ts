import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHash } from 'node:crypto'
import { createHandoffSalt, handoffPreview, verifyAttachment } from '../src/operations/handoff.ts'
import { compareDrift, driftSummary } from '../src/operations/drift.ts'
import type { IncidentCase } from '../src/operations/incidentCase.ts'

const file = Buffer.from('original file fixture')
const sha256 = createHash('sha256').update(file).digest('hex')
const time = '2026-12-16T20:16:01.123Z'
const device = 'core-west'
const resource = 'private-resource'
const data: IncidentCase = {
    ticket: 'INC-44', owner: 'Alice', nextAction: 'private plan', notes: 'private notes',
    snapshots: [{ device, resource, time, command: 'show interfaces', raw: 'private-snapshot' }],
    review: [{ id: 'west', window: 'maintenance', name: 'private window', timed: true }],
    entries: [{ time, command: 'private-command', device, deviceId: 'private-id', resource, state: 'pending', phase: 'change', output: 'private-output' }],
    path: [
        { time, resource, vantage: device, test: 'TLS', status: 'unresolved', output: 'private-error', peer: '192.0.2.71' },
        { time, resource, vantage: device, test: 'private-operator-text', status: 'observed', output: 'private-warning' },
    ],
    attachments: [{ resource, device, name: 'private-name.pcap', sha256, time, frames: 1, first: time, last: time }],
    analyses: [{ kind: 'private type', resource, time, text: 'private analysis' }],
}
const all = { includeSnapshots: true, includeChanges: true, includePaths: true, includeAttachments: true }

test('handoff includes only selected evidence and uses one alias across views per case', () => {
    const salt = createHandoffSalt()
    const preview = handoffPreview(data, salt)
    assert.equal(preview.split('\n').length, 2)
    assert.doesNotMatch(preview, /private|2026|SHA-256|INC-44/)
    const args = { ...all, facts: 'The test on core-west used 192.0.2.71', owner: 'Alice' }
    const brief = handoffPreview(data, salt, args)
    assert.equal(brief, handoffPreview(data, salt, args))
    assert.match(brief, /unresolved/)
    assert.match(brief, /change · unknown/)
    assert.match(brief, /Operator evidence/)
    assert.ok(brief.includes(sha256))
    assert.doesNotMatch(brief, /private|show interfaces|192\.0\.2\.71|core-west|Alice|INC-44/)
    assert.ok(!brief.includes(salt))
    const aliases = brief.match(/Asset-[a-f0-9]{12}/g)
    assert.equal(aliases?.length, 6)
    assert.equal(new Set(aliases).size, 1)
    assert.equal(new Set(brief.match(/Endpoint-[a-f0-9]{12}/g)).size, 1)
    assert.ok(!handoffPreview(data, createHandoffSalt(), args).includes(aliases![0]))
    assert.ok(!handoffPreview({ ...data, ticket: 'another' }, salt, args).includes(aliases![0]))
    assert.throws(() => handoffPreview(data, '', args))
})

test('manual narratives suppress obvious credentials, hidden controls, direct echoes and unchecked values', () => {
    for (const facts of ['password example', 'Bearer cookie', 'private-output', 'show interfaces', 'private notes',
        'ssh-ed25519 any', 'host\nsection', 'https://private.invalid', 'api_key value', 'a\u202eb', 'Alice@example.invalid']) {
        const text = handoffPreview(data, createHandoffSalt(), { facts })
        assert.match(text, /withheld for review/)
        assert.ok(!text.includes(facts))
    }
    assert.throws(() => handoffPreview(data, createHandoffSalt(), { facts: 'x'.repeat(513) }))
    const invalid = structuredClone(data)
    invalid.attachments[0].sha256 = 'untrusted'
    assert.throws(() => handoffPreview(invalid, createHandoffSalt(), all))
    const large = { ...data, entries: Array(500).fill(data.entries[0]) }
    assert.throws(() => handoffPreview(large, createHandoffSalt(), all), /fewer/)
})

test('attachment verification requires all original bytes and a full digest', () => {
    assert.ok(verifyAttachment(file, sha256.toUpperCase()))
    assert.equal(verifyAttachment(file, sha256.slice(0, 12)), false)
    assert.equal(verifyAttachment(Buffer.concat([file, Buffer.from('x')]), sha256), false)
    assert.equal(verifyAttachment(file.subarray(1), sha256), false)
})

test('drift normalizes indentation in known rows and distinguishes insertions from moves and duplicate deletions', () => {
    const header = 'ip access-list extended sample'
    const a = ' permit tcp any any eq 443'
    const b = ' deny ip any any'
    const baseline = [header, a, b].join('\r\n')
    const same = ['# comment', header, '   permit  tcp any any eq 443 ', '', b, '!'].join('\n')
    const normalized = compareDrift(baseline, same)
    assert.deepEqual(normalized.changes, [])
    assert.notEqual(normalized.baselineSha256, normalized.currentSha256)
    const moved = compareDrift(baseline, [header, b, a].join('\n'))
    assert.equal(moved.changes.length, 1)
    assert.equal(moved.changes[0].kind, 'reordered')
    assert.equal(moved.changes[0].category, 'policy')
    const added = compareDrift(baseline, [header, ' remark detail', a, b].join('\n'))
    assert.deepEqual(added.changes.map(x => x.kind), ['added'])
    const removed = compareDrift([header, a, a, b].join('\n'), baseline)
    assert.deepEqual(removed.changes.map(x => x.kind), ['removed'])
    const scope = compareDrift(baseline, [header + '2', a, b].join('\n'))
    assert.equal(scope.changes.length, 6)
})

test('drift classifies selected IOS, Junos, Linux and OpenSSH settings without echoing credentials or unknown syntax', () => {
    const report = compareDrift('', [
        'ip route 192.0.2.0 255.255.255.0 192.0.2.1',
        'set routing-options static route 192.0.2.0/24 next-hop 192.0.2.1',
        'default via 192.0.2.1 dev eth0',
        'set security policies from-zone A to-zone B policy SEC then permit',
        'username alice secret private-credential',
        'set system login user alice authentication plain-text-password private-credential',
        'KexAlgorithms curve25519-sha256',
        'edge ssh-ed25519 fakepublickey',
        'unrecognized private-token',
    ].join('\n'))
    assert.deepEqual(report.changes.map(c => c.category), ['route', 'route', 'route', 'policy', 'identity', 'identity', 'trust', 'trust', 'unknown'])
    assert.equal(report.unknown, 1)
    assert.match(driftSummary(report), /Unsupported syntax/)
    assert.doesNotMatch(JSON.stringify(report), /private-token|private-credential|fakepublickey|alice/)
    assert.throws(() => compareDrift('a'.repeat(8193), ''))
    assert.throws(() => compareDrift('', 'a\n'.repeat(20001)))
    assert.throws(() => compareDrift('a'.repeat(2097153), ''))
})
