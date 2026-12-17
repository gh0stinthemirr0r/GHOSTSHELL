import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import * as os from 'node:os'
import { ScriptFiles } from '../src/scripting/scriptFiles'
import { ScheduleApproval } from '../src/scripting/scheduleApproval'

test('schedule approval is local and bound to the exact file, reviewed digest and permissions', () => {
    const data = new Map<string, string>()
    const approval = new ScheduleApproval({ getItem: k => data.get(k) ?? null, setItem: (k, v) => data.set(k, v), removeItem: k => data.delete(k) })
    assert.equal(approval.matches('a.js', 'v1', ['ui']), false)
    approval.set('a.js', 'v1', ['ui'], true)
    assert.equal(approval.matches('a.js', 'v1', ['ui']), true)
    assert.equal(approval.matches('b.js', 'v1', ['ui']), false)
    assert.equal(approval.matches('a.js', 'v2', ['ui']), false)
    assert.equal(approval.matches('a.js', 'v1', ['ui', 'network']), false)
    approval.set('a.js', 'v1', ['ui'], false)
    assert.equal(approval.matches('a.js', 'v1', ['ui']), false)
})

test('a script stays inside its approved directory across reads, writes, appends and junction replacement', async t => {
    if (process.platform !== 'win32' || process.arch !== 'x64') {
        t.skip('The checked-in native binding targets Windows x64')
        return
    }
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ghostshell-script-grant-'))
    const grant = path.join(root, 'approved')
    const outside = path.join(root, 'outside')
    const linked = path.join(grant, 'linked')
    const sentinel = path.join(outside, 'secret.txt')
    const files = new ScriptFiles([`fs:${grant}`])
    try {
        await fs.mkdir(outside)
        await fs.writeFile(sentinel, 'original')
        await fs.symlink(outside, linked, 'junction')
        await assert.rejects(files.read(path.join(linked, 'secret.txt')))
        await assert.rejects(files.write(path.join(linked, 'new.txt'), 'outside', false))
        await assert.rejects(files.write(path.join(linked, 'secret.txt'), 'outside', true))
        assert.throws(() => files.list(linked))
        await assert.rejects(files.write(sentinel, '', false))
        assert.equal(await fs.readFile(sentinel, 'utf8'), 'original')
        assert.deepEqual(await fs.readdir(outside), ['secret.txt'])
        const target = path.join(grant, 'nested', 'ok.txt')
        await files.write(target, 'first', false)
        await files.write(target, 'second', false)
        await files.write(target, '+third', true)
        assert.equal(await files.read(target), 'second+third')
        assert.deepEqual(files.list(path.dirname(target)), ['ok.txt'])
        await fs.unlink(linked)
        await fs.symlink(outside, linked, 'junction')
        assert.throws(() => new ScriptFiles([`fs:${linked}`]))
    } finally {
        files.close()
        await fs.rm(root, { recursive: true, force: true })
    }
})
