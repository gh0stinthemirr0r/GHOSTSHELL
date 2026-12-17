import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { compileRules, findMatches, validatePattern, DEFAULT_RULES } from '../src/highlight/rules.ts'
import { stripAnsi, expandFileName, PlainLogFormatter } from '../src/logging/logFormat.ts'

describe('keyword highlighting rules (F-504)', () => {
    const rules = compileRules(DEFAULT_RULES)

    it('finds errors, warnings, successes and IP addresses', () => {
        const text = 'ERROR: connection refused by 10.0.0.12:22, retrying... OK'
        const found = findMatches(text, rules).map(m => `${m.rule.name}:${text.slice(m.start, m.end)}`)
        assert.deepEqual(found, ['Errors:ERROR', 'Errors:refused', 'IP addresses:10.0.0.12:22', 'Warnings:retrying', 'Success:OK'])
    })

    it('does not match inside words', () => {
        assert.deepEqual(findMatches('terrorist errorless', rules), [])
    })

    it('earlier rules win overlapping matches', () => {
        const custom = compileRules([
            { name: 'a', pattern: 'foobar', color: 'danger' },
            { name: 'b', pattern: 'bar', color: 'success' },
        ])
        assert.deepEqual(findMatches('foobar bar', custom).map(m => m.rule.name), ['a', 'b'])
    })

    it('skips invalid, disabled and empty-matching rules', () => {
        const compiled = compileRules([
            { name: 'bad', pattern: '(', color: 'danger' },
            { name: 'off', pattern: 'x', color: 'danger', enabled: false },
            { name: 'empty', pattern: 'a*', color: 'danger' },
            { name: 'ok', pattern: 'y', color: 'danger' },
        ])
        assert.deepEqual(compiled.map(c => c.rule.name), ['ok'])
        assert.ok(validatePattern('('))
        assert.equal(validatePattern('a*'), 'Pattern matches empty text')
        assert.equal(validatePattern('\\d+'), null)
    })
})

describe('session log formatting (F-506)', () => {
    it('strips control sequences', () => {
        assert.equal(stripAnsi('\x1b[1;31mred\x1b[0m \x1b]0;title\x07done\x1b]133;A\x1b\\'), 'red done')
    })

    it('stamps lines and flattens carriage-return redraws', () => {
        const f = new PlainLogFormatter(true, () => new Date(2026, 10, 5, 9, 8, 7))
        assert.equal(f.format('a\r\nb'), '[09:08:07] a\n[09:08:07] b')
        assert.equal(f.format('c\r\n'), 'c\n')
        assert.equal(f.format('10%\r20%\r\n'), '[09:08:07] 10%20%\n')
    })

    it('keeps escape sequences split across chunks out of the log', () => {
        const f = new PlainLogFormatter(false)
        assert.equal(f.format('hello \x1b[3'), 'hello ')
        assert.equal(f.format('1mworld\x1b[0m'), 'world')
    })

    it('expands file name templates safely', () => {
        const date = new Date(2026, 10, 5, 14, 3, 9)
        assert.equal(expandFileName('%profile%_%date%_%time%.log', { profile: 'CMD (GhostLine)', date }), 'CMD (GhostLine)_2026-11-05_14-03-09.log')
        assert.equal(expandFileName('%host%:%profile%.log', { host: 'web/1', profile: 'a|b', date }), 'web_1_a_b.log')
    })
})

describe('encrypted session logs', () => {
    it('writes a sealed .gslog that decrypts to the plain log and detects tampering', async () => {
        const fs = await import('node:fs')
        const os = await import('node:os')
        const path = await import('node:path')
        const crypto = await import('node:crypto')
        const { Subject } = await import('rxjs')
        const { SessionLogger, encryptedLogPath } = await import('../src/logging/sessionLogger.ts')
        const records = await import('../../ghostshell-core/src/ghostvault/records.ts')

        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-log-'))
        const key = crypto.randomBytes(32)
        const header = { kind: 'ghostshell-session-log', fileId: 'f1', vaultId: 'v1', created: '2026-11-05T00:00:00.000Z', format: 'plain' }
        let disposed = false
        const sealer = {
            headerLine: records.recordHeaderLine(header),
            seal: (i: number, data: Buffer) => records.sealRecord(key, header, i, data),
            end: (i: number) => records.sealEndMarker(key, header, i),
            dispose: () => { disposed = true },
        }
        const output = new Subject<string>()
        const logger = new SessionLogger()
        const file = logger.start({ output$: output, binaryOutput$: new Subject() }, {
            autoStart: false, directory: dir, fileName: 'demo.log', format: 'plain', timestamps: false,
        }, { profile: 'demo' }, sealer)
        assert.equal(path.basename(file), 'demo.gslog')
        output.next('\x1b[31msecret\x1b[0m output\r\n')
        logger.flush()
        output.next('more\r\n')
        logger.stop()
        assert.ok(disposed, 'the file key is wiped')
        await new Promise(resolve => setTimeout(resolve, 100))

        const text = fs.readFileSync(file, 'utf-8')
        assert.ok(!text.includes('secret'), 'no plaintext on disk')
        const opened = records.openRecordFile(text, () => Buffer.from(key))
        assert.ok(opened.complete)
        const plain = Buffer.concat(opened.records).toString('utf-8')
        assert.match(plain, /^# GHOSTSHELL session log · demo/)
        assert.match(plain, /secret output\nmore\n/)
        assert.match(plain, /# log closed/)

        const lines = text.trim().split('\n');
        [lines[1], lines[2]] = [lines[2], lines[1]]
        assert.throws(() => records.openRecordFile(lines.join('\n'), () => Buffer.from(key)), /failed authentication/)
        assert.equal(encryptedLogPath(path.join(dir, 'demo.log'), p => p === file), path.join(dir, 'demo_1.gslog'))
        fs.rmSync(dir, { recursive: true, force: true })
    })
})

describe('button send grammar (F-503)', () => {
    it('decodes escapes and pauses', async () => {
        const { parseSendSequence } = await import('../src/buttons/sendSequence.ts')
        // inputs are typed the way a user writes them in settings: backslash sequences as text
        const raw = String.raw
        assert.deepEqual(parseSendSequence(raw`show run\r`), [{ text: 'show run\r' }])
        assert.deepEqual(parseSendSequence(raw`a\tb\nc\e[0m\b`), [{ text: 'a\tb\nc\x1b[0m\b' }])
        assert.deepEqual(parseSendSequence(raw`enable\r\psecret\r`), [{ text: 'enable\r' }, { pauseMs: 1000 }, { text: 'secret\r' }])
        assert.deepEqual(parseSendSequence(raw`\x03\x1B\\`), [{ text: '\x03\x1b\\' }])
        assert.deepEqual(parseSendSequence(raw`\q \x4 end\ `.trimEnd()), [{ text: raw`\q \x4 end\ `.trimEnd() }], 'unknown escapes stay as typed')
        assert.deepEqual(parseSendSequence(raw`\p\p`, 250), [{ pauseMs: 250 }, { pauseMs: 250 }])
    })

    it('fills template variables once per name', async () => {
        const { templateVariables, fillTemplate } = await import('../src/buttons/sendSequence.ts')
        const t = String.raw`interface {iface}\r description {desc} on {iface} {{literal}}\r`
        assert.deepEqual(templateVariables(t), ['iface', 'desc'])
        assert.equal(fillTemplate(t, { iface: 'Gi0/1', desc: 'uplink' }), String.raw`interface Gi0/1\r description uplink on Gi0/1 {literal}\r`)
        assert.equal(fillTemplate('{missing}', {}), '{missing}')
        assert.deepEqual(templateVariables('no vars {} { x }'), [])
    })
})
