import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HistoryStore, shouldRecord, fuzzyMatch } from '../src/engine/history.ts'
import { expandAliases, expandMacro, isValidAliasName } from '../src/engine/aliases.ts'

function store (...commands: Array<string | [string, string]>): HistoryStore {
    const s = new HistoryStore()
    let t = 1
    for (const c of commands) {
        const [command, cwd] = Array.isArray(c) ? c : [c, undefined]
        s.add({ command, cwd, time: t++ })
    }
    return s
}

describe('GhostLine history', () => {
    it('retains repeat events and deduplicates navigation', () => {
        const s = store('dir', 'git status', 'dir')
        assert.deepEqual(s.entries.map(e => e.command), ['dir', 'git status', 'dir'])
        assert.deepEqual(s.prefixMatches(''), ['dir', 'git status'])
    })

    it('prefix navigation is newest first and case-insensitive', () => {
        const s = store('git pull', 'dir', 'Git status')
        assert.deepEqual(s.prefixMatches('git'), ['Git status', 'git pull'])
        assert.deepEqual(s.prefixMatches(''), ['Git status', 'dir', 'git pull'])
    })

    it('suggests from the same directory first', () => {
        const s = store(['npm run build', 'C:\\a'], ['npm test', 'C:\\b'])
        assert.equal(s.suggest('npm', 'C:\\a'), 'npm run build')
        assert.equal(s.suggest('npm', 'C:\\c'), 'npm test')
        assert.equal(s.suggest('npm test', null), null)
        assert.equal(s.suggest('  ', null), null)
    })

    it('searches substrings first, then fuzzy', () => {
        const s = store('docker compose up', 'git checkout main', 'kubectl get pods')
        const exact = s.search('check')
        assert.equal(exact[0].entry.command, 'git checkout main')
        assert.deepEqual(exact[0].positions, [4, 5, 6, 7, 8])
        const fuzzy = s.search('kgp')
        assert.equal(fuzzy[0].entry.command, 'kubectl get pods')
        assert.equal(fuzzyMatch('abc', 'acb'), null)
    })

    it('recalls the last argument', () => {
        const s = store('mkdir build', 'cd build')
        assert.equal(s.lastArgument(0), 'build')
        assert.equal(s.lastArgument(5), null)
    })

    it('scopes every recall path and suppresses sensitive input before indexing', () => {
        const s = new HistoryStore()
        s.add({ command: 'show ip route', scope: 'blue', time: 10 })
        assert.equal(s.suggest('sho', null, 'red'), null)
        assert.deepEqual(s.prefixMatches('show', 'red'), [])
        assert.deepEqual(s.search('', { scope: 'red' }), [])
        assert.equal(s.lastArgument(0, 'red'), null)
        assert.equal(s.latest('show ip route', 'red'), null)
        assert.equal(s.lastArgument(0, 'blue'), 'route')
        for (const command of ['curl --password sample', 'snmp-server community example', 'set secret xxx', 'show\nnext', 'https://name:demo@example.invalid', 'curl -H Authorization:Bearer']) {
            assert.equal(shouldRecord(command, { ignoreSpace: true, ignorePatterns: [] }), false)
        }
    })

    it('applies privacy rules', () => {
        const privacy = { ignoreSpace: true, ignorePatterns: ['(?i)secret-project'] }
        assert.equal(shouldRecord(' dir', privacy), false)
        assert.equal(shouldRecord('curl -H token=abc123', privacy), false)
        assert.equal(shouldRecord('set GH=ghp_abcdefghijklmnopqrstuvwxyz0123', privacy), false)
        assert.equal(shouldRecord('cd SECRET-PROJECT', privacy), false)
        assert.equal(shouldRecord('git status', privacy), true)
        assert.equal(shouldRecord('   ', privacy), false)
    })

    it('trims to the maximum size', () => {
        const s = new HistoryStore(2)
        s.add({ command: 'a', time: 1 })
        s.add({ command: 'b', time: 2 })
        s.add({ command: 'c', time: 3 })
        assert.deepEqual(s.entries.map(e => e.command), ['b', 'c'])
    })
})

describe('GhostLine aliases', () => {
    const aliases = { ll: 'dir /a $*', gco: 'git checkout $1', '..': 'cd ..', both: 'echo $1$Techo $2', redir: 'type $1 $G out.txt' }

    it('expands doskey-style parameters', () => {
        assert.equal(expandAliases('ll /s', aliases), 'dir /a /s')
        assert.equal(expandAliases('LL', aliases), 'dir /a')
        assert.equal(expandAliases('gco main extra', aliases), 'git checkout main')
        assert.equal(expandAliases('..', aliases), 'cd ..')
        assert.equal(expandAliases('both a b', aliases), 'echo a & echo b')
        assert.equal(expandAliases('redir x.txt', aliases), 'type x.txt > out.txt')
        assert.equal(expandMacro('echo $$1', ''), 'echo $1')
    })

    it('leaves other lines alone, and a leading space bypasses aliases', () => {
        assert.equal(expandAliases('dir', aliases), 'dir')
        assert.equal(expandAliases(' ll', aliases), ' ll')
        assert.equal(expandAliases('echo ll', aliases), 'echo ll')
    })

    it('keeps quoted arguments together', () => {
        assert.equal(expandAliases('gco "my branch"', aliases), 'git checkout "my branch"')
    })

    it('validates alias names', () => {
        assert.equal(isValidAliasName('gs'), true)
        assert.equal(isValidAliasName('a b'), false)
        assert.equal(isValidAliasName('x|y'), false)
    })
})
