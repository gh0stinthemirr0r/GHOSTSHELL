import assert from 'node:assert/strict'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, it } from 'node:test'
import { fsAllowed, parseDuration, parseManifest, promptPattern, transformScript } from '../src/scripting/manifest.ts'
import { compressSteps, isPasswordPrompt, lastLine, macroToScript, promptSuffix, scaleDelays } from '../src/scripting/macro.ts'

describe('scripts (F-508)', () => {
    const source = [
        '// @name Check interfaces',
        '// @description Lists interfaces that are down',
        '// @permissions sessions, vault, fs:C:\\reports, bogus, network',
        '// @param site "Site code" FRA',
        '// @param verbose',
        '// @schedule every 30m',
        '',
        "import { gs } from 'ghostshell'",
        'export default async function run () {',
        '    return gs.params.site',
        '}',
    ].join('\n')

    it('reads the header', () => {
        const m = parseManifest(source, 'file')
        assert.equal(m.name, 'Check interfaces')
        assert.equal(m.description, 'Lists interfaces that are down')
        assert.deepEqual(m.permissions, ['ui', 'sessions', 'vault', 'fs:C:\\reports', 'network'])
        assert.deepEqual(m.params, [{ name: 'site', prompt: 'Site code', default: 'FRA' }, { name: 'verbose', prompt: 'verbose', default: '' }])
        assert.equal(m.everyMs, 30 * 60000)
        assert.equal(parseManifest('', 'fallback').name, 'fallback')
        assert.equal(parseDuration('5s'), null, 'schedules run at most every 10 s')
        assert.equal(parseDuration('2h'), 7200000)
    })

    it('turns module syntax into a runnable body', async () => {
        const body = transformScript(source)
        assert.ok(!/import .* from 'ghostshell'/.test(body))
        const AsyncFunction = Object.getPrototypeOf(async function () { }).constructor
        const run = new AsyncFunction('gs', 'console', '__exports', body)
        assert.equal(await run({ params: { site: 'AMS' } }, console, {}), 'AMS')
        const plain = new AsyncFunction('gs', 'console', '__exports', transformScript('return 1 + 1'))
        assert.equal(await plain({}, console, {}), 2)
    })

    it('limits file access to the folders a script declares', () => {
        const root = path.join(os.tmpdir(), 'gs-scripts-root')
        const perms = [`fs:${root}`] as any
        assert.ok(fsAllowed(perms, path.join(root, 'a', 'b.txt')))
        assert.ok(fsAllowed(perms, root))
        assert.ok(!fsAllowed(perms, path.join(root, '..', 'escape.txt')))
        assert.ok(!fsAllowed(perms, root + '-sibling/x'))
        assert.ok(!fsAllowed(['sessions'] as any, root))
    })

    it('builds a literal prompt pattern', () => {
        const p = promptPattern('router(config)# ')
        assert.ok(new RegExp(p.source).test('...\nrouter(config)#'))
        assert.ok(!new RegExp(p.source).test('routerXconfig)#'))
    })
})

describe('macros (F-509)', () => {
    it('detects password prompts', () => {
        assert.ok(isPasswordPrompt('Password:'))
        assert.ok(isPasswordPrompt('[sudo] password for ghost: '))
        assert.ok(isPasswordPrompt('Enter passphrase for key /home/x/.ssh/id_ed25519: '))
        assert.ok(isPasswordPrompt('Enter PIN: '))
        assert.ok(!isPasswordPrompt('user@host:~$ '))
        assert.ok(!isPasswordPrompt('Last password change: Jan 01'))
        assert.equal(lastLine('a\r\nb\r\n\r\n'), 'b')
    })

    it('compresses fast typing and scales delays', () => {
        const steps = compressSteps([
            { data: 'l', delayMs: 900 }, { data: 's', delayMs: 80 }, { data: '\r', delayMs: 100 },
            { data: 'p', delayMs: 2000 }, { secret: 'Password:', delayMs: 50 }, { data: '\r', delayMs: 0 },
        ])
        assert.deepEqual(steps, [{ data: 'ls\r', delayMs: 900 }, { data: 'p', delayMs: 2000 }, { secret: 'Password:', delayMs: 50 }, { data: '\r', delayMs: 0 }])
        assert.deepEqual(scaleDelays(steps, 0.5).map(s => s.delayMs), [450, 1000, 25, 0])
    })

    it('keeps the stable end of a prompt', () => {
        assert.equal(promptSuffix('user@host:~/src$ '), '$')
        assert.equal(promptSuffix('router#'), 'router#')
        assert.equal(promptSuffix('Password:'), 'Password:')
        assert.equal(promptSuffix('[sudo] password for ghost:'), 'ghost:')
    })

    it('writes a script that waits for each prompt and asks for secrets', async () => {
        const script = macroToScript('Login', [
            { prompt: 'login:', line: 'admin', secret: false },
            { prompt: 'Password:', line: null, secret: true },
            { prompt: 'router#', line: 'show version', secret: false },
        ], new Date('2026-11-05T10:00:00Z'))
        assert.match(script, /^\/\/ @name Login$/m)
        assert.match(script, /await s\.waitFor\(\/login:\\s\*\$\//)
        assert.match(script, /gs\.ui\.prompt\("Password:", '', \{ secret: true \}\)/)
        assert.ok(!script.includes('hunter2'))
        // the generated script runs against a fake session
        const sent: string[] = []
        const waited: string[] = []
        const gs = {
            sessions: { active: async () => ({ waitFor: async (re: RegExp) => { waited.push(re.source) }, sendLine: async (t: string) => { sent.push(t) } }) },
            ui: { prompt: async () => 's3cret' },
        }
        const AsyncFunction = Object.getPrototypeOf(async function () { }).constructor
        const { transformScript } = await import('../src/scripting/manifest.ts')
        await new AsyncFunction('gs', 'console', '__exports', transformScript(script))(gs, console, {})
        assert.deepEqual(sent, ['admin', 's3cret', 'show version'])
        assert.deepEqual(waited, ['login:\\s*$', 'Password:\\s*$', 'router#\\s*$'])
    })
})
