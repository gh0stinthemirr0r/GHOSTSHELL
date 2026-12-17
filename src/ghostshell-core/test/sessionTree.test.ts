import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { detectEnvironment, gridColumns, gridPlacement, highlightParts, matchesSession, queryTokens, rangeBetween } from '../src/sessionTree.ts'

describe('session manager search (F-501)', () => {
    const web = { name: 'web01 frontend', host: '10.20.0.5', user: 'deploy', description: 'Nginx edge', groupPath: 'Datacenter FRA/Linux', type: 'ssh' }

    it('matches every word against name, host, user, description, folder and type', () => {
        assert.ok(matchesSession(web, queryTokens('web')))
        assert.ok(matchesSession(web, queryTokens('10.20 deploy')))
        assert.ok(matchesSession(web, queryTokens('fra nginx')))
        assert.ok(matchesSession(web, queryTokens('SSH')))
        assert.ok(!matchesSession(web, queryTokens('web db')))
        assert.ok(matchesSession(web, queryTokens('   ')))
    })

    it('highlights every occurrence of every word', () => {
        assert.deepEqual(highlightParts('web01 web', queryTokens('WEB')), [
            { text: 'web', hit: true }, { text: '01 ', hit: false }, { text: 'web', hit: true },
        ])
        assert.deepEqual(highlightParts('prod-db', []), [{ text: 'prod-db', hit: false }])
        assert.deepEqual(highlightParts('abc', queryTokens('ab bc')), [{ text: 'abc', hit: true }])
    })

    it('detects the environment from whole words, production first', () => {
        assert.equal(detectEnvironment(['web-prod01', '10.0.0.1']), 'prod')
        assert.equal(detectEnvironment(['db', 'db.prd.example.com']), 'prod')
        assert.equal(detectEnvironment(['api', null, 'Staging']), 'stage')
        assert.equal(detectEnvironment(['uat-app']), 'stage')
        assert.equal(detectEnvironment(['lab-switch']), 'dev')
        assert.equal(detectEnvironment(['product-catalog']), null, 'no partial words')
        assert.equal(detectEnvironment(['live-01'], ['live']), 'prod', 'configurable production words')
        assert.equal(detectEnvironment([]), null)
    })

    it('lays out tiled connections as a grid', () => {
        assert.equal(gridColumns(1), 1)
        assert.equal(gridColumns(4), 2)
        assert.equal(gridColumns(5), 3)
        // 5 panes: row 1 = 0 1 2, row 2 = 3 below 0, 4 below 1
        assert.deepEqual([1, 2, 3, 4].map(i => gridPlacement(i, 5)), [
            { relative: 0, side: 'r' }, { relative: 1, side: 'r' }, { relative: 0, side: 'b' }, { relative: 1, side: 'b' },
        ])
        assert.deepEqual(rangeBetween(5, 2), [2, 3, 4, 5])
    })
})
