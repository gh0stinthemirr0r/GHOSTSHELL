import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { compileRules, findMatches } from '../src/highlight/rules.ts'
import { PACKS, packRules } from '../src/highlight/packs.ts'

describe('output highlighting packs (F-612)', () => {
    for (const pack of PACKS) {
        it(`${pack.name} colors its sample output exactly`, () => {
            const compiled = compileRules(pack.rules)
            assert.equal(compiled.length, pack.rules.length, 'every rule compiles and cannot match empty text')
            let found = 0
            let correct = 0
            for (const sample of pack.samples) {
                const spans = findMatches(sample.line, compiled).map(m => [sample.line.slice(m.start, m.end), m.rule.color])
                found += spans.length
                correct += spans.filter((s, i) => sample.expect[i] && s[0] === sample.expect[i][0] && s[1] === sample.expect[i][1]).length
                assert.deepEqual(spans, sample.expect, sample.line)
            }
            // acceptance: at least 95 % of colored spans are expected ones
            assert.ok(found === 0 || correct / found >= 0.95)
        })
    }

    it('applies packs by scope and after user rules', () => {
        assert.deepEqual(packRules({}, undefined), [])
        const all = packRules({ 'cisco-ios': 'all' }, undefined)
        assert.equal(all.length, PACKS[0].rules.length)
        assert.match(all[0].name, /^Cisco IOS: /)
        assert.equal(packRules({ junos: 'group-1' }, 'group-2').length, 0, 'other folders are not affected')
        assert.ok(packRules({ junos: 'group-1' }, 'group-1').length > 0)
        // a user rule listed first wins an overlapping span
        const rules = compileRules([{ name: 'mine', pattern: '\\bdown\\b', color: 'muted' }, ...all])
        const spans = findMatches('Gi0/1 is down', rules).map(m => m.rule.color)
        assert.deepEqual(spans, ['accent', 'muted'])
        assert.equal(new Set(PACKS.map(p => p.id)).size, PACKS.length, 'pack ids are unique')
    })
})
