import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { tokenize, wordAt, unquote, quoteForCmd } from '../src/engine/tokenizer.ts'

const kinds = (line: string) => tokenize(line).tokens.filter(t => t.kind !== 'whitespace').map(t => `${t.kind}:${line.slice(t.start, t.end)}`)

describe('GhostLine cmd tokenizer', () => {
    it('classifies commands, flags, arguments and separators', () => {
        assert.deepEqual(kinds('dir /s /b & echo done'), [
            'command:dir', 'flag:/s', 'flag:/b', 'separator:&', 'command:echo', 'argument:done',
        ])
        assert.deepEqual(kinds('git log --oneline | findstr fix && cls'), [
            'command:git', 'argument:log', 'flag:--oneline', 'separator:|', 'command:findstr', 'argument:fix', 'separator:&&', 'command:cls',
        ])
    })

    it('handles redirections with handles and targets', () => {
        assert.deepEqual(kinds('build.cmd > out.log 2>&1'), ['command:build.cmd', 'redirect:>', 'target:out.log', 'redirect:2>&1'])
        assert.deepEqual(kinds('type a.txt >> b.txt'), ['command:type', 'argument:a.txt', 'redirect:>>', 'target:b.txt'])
        assert.deepEqual(kinds('sort < in.txt'), ['command:sort', 'redirect:<', 'target:in.txt'])
    })

    it('keeps quoted text and caret escapes inside one word', () => {
        const { tokens, spans } = tokenize('echo "a & b" x^&y')
        const words = tokens.filter(t => t.kind !== 'whitespace')
        assert.equal(words.length, 3)
        assert.equal(words[1].value, 'a & b')
        assert.equal(words[2].value, 'x&y')
        assert.deepEqual(spans.map(s => s.kind), ['string', 'escape'])
    })

    it('marks environment variables', () => {
        const { spans } = tokenize('cd %USERPROFILE%\\Documents & echo !x!')
        assert.deepEqual(spans.filter(s => s.kind === 'envvar').length, 2)
    })

    it('does not treat Unix-style paths as flags', () => {
        assert.deepEqual(kinds('git push origin/main'), ['command:git', 'argument:push', 'argument:origin/main'])
        assert.deepEqual(kinds('ls /usr/bin/'), ['command:ls', 'argument:/usr/bin/'])
    })

    it('starts a command after an opening parenthesis', () => {
        assert.deepEqual(kinds('(echo a & echo b)'), ['paren:(', 'command:echo', 'argument:a', 'separator:&', 'command:echo', 'argument:b', 'paren:)'])
    })

    it('finds the word under the cursor with its command context', () => {
        const a = wordAt('git checkout ma', 15)
        assert.equal(a.kind, 'argument')
        assert.equal(a.command, 'git')
        assert.deepEqual(a.args, ['checkout'])
        assert.equal(a.prefix, 'ma')

        const b = wordAt('dir & no', 8)
        assert.equal(b.kind, 'command')
        assert.equal(b.prefix, 'no')

        const c = wordAt('cd ', 3)
        assert.equal(c.kind, 'argument')
        assert.equal(c.command, 'cd')
        assert.equal(c.prefix, '')

        const d = wordAt('', 0)
        assert.equal(d.kind, 'command')

        const e = wordAt('cd "Program Fi', 14)
        assert.equal(e.prefix, 'Program Fi')
        assert.equal(e.quoted, true)
    })

    it('quotes completions that need it', () => {
        assert.equal(quoteForCmd('Program Files\\', true), '"Program Files\\')
        assert.equal(quoteForCmd('my file.txt', false), '"my file.txt"')
        assert.equal(quoteForCmd('plain.txt', false), 'plain.txt')
        assert.equal(unquote('"a b"^&c'), 'a b&c')
    })
})
