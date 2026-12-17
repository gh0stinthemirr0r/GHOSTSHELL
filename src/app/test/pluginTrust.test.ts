import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, linkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { builtinPlugins } from '../../scripts/vars.mjs'
import { builtinHashes } from '../../scripts/builtin-integrity.mjs'
import { desktopProfileAllowed } from '../../ghostshell-core/src/desktopCompatibility'
import { PluginManager } from '../lib/pluginManager'
import {
    activationFile, authorizeCompatibility, BUILTINS, pluginRestriction, readActivation, readCatalog,
    selectedPlugins, validPluginName, validPluginVersion, verifiedEntry, verifyBuiltins,
} from '../lib/pluginTrust'

describe('reviewed desktop compatibility', () => {
    let root: string
    let dir: string
    let user: string
    const env = process.env.GHOSTSHELL_BUNDLED_PLUGINS_ONLY
    const resources = process.resourcesPath
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    const catalog = (overrides = {}) => {
        const packages = ['1.0.0', '2.0.0'].map(version => {
            const bytes = Buffer.from('module.exports = ' + JSON.stringify(version))
            const sha256 = createHash('sha256').update(bytes).digest('hex')
            writeFileSync(join(dir, sha256 + '.cjs'), bytes)
            return { packageName: 'tabby-sample', version, sha256, author: 'Test', description: 'Fixture', capabilities: ['desktop.full'] }
        })
        const payload = JSON.stringify({ schema: 1, revision: 3, issued: new Date(Date.now() - 10000).toISOString(),
            expires: new Date(Date.now() + 60000).toISOString(), packages, ...overrides })
        const signature = sign(null, Buffer.from('ghostshell-desktop-catalog-v1\0' + payload), privateKey).toString('base64')
        writeFileSync(join(dir, 'catalog.json'), JSON.stringify({ payload, signature }))
        return packages
    }
    beforeEach(() => {
        root = mkdtempSync(join(tmpdir(), 'gs-plugin-test-'))
        dir = join(root, 'desktop-plugins')
        user = join(root, 'user')
        mkdirSync(dir)
        mkdirSync(user)
        writeFileSync(join(root, 'desktop-plugin-root.pem'), publicKey.export({ type: 'spki', format: 'pem' }))
        writeFileSync(join(root, 'desktop-plugin-min-revision'), '3')
        Object.defineProperty(process, 'resourcesPath', { configurable: true, value: root })
        process.env.GHOSTSHELL_BUNDLED_PLUGINS_ONLY = '0'
    })
    afterEach(() => {
        if (env === undefined) { delete process.env.GHOSTSHELL_BUNDLED_PLUGINS_ONLY } else { process.env.GHOSTSHELL_BUNDLED_PLUGINS_ONLY = env }
        if (resources === undefined) { delete (process as any).resourcesPath } else { Object.defineProperty(process, 'resourcesPath', { configurable: true, value: resources }) }
        rmSync(root, { recursive: true, force: true })
    })
    it('checks exact bundled inventory, ignores added folders, and rejects modified entries and versions', () => {
        assert.deepEqual(BUILTINS, builtinPlugins.filter(name => name !== 'ghostshell-web'))
        for (const name of [...BUILTINS, 'ghostshell-extra']) {
            const folder = join(root, name)
            mkdirSync(join(folder, 'dist'), { recursive: true })
            writeFileSync(join(folder, 'package.json'), JSON.stringify({ name, version: '1', main: 'dist/index.js', keywords: ['ghostshell-builtin-plugin'] }))
            writeFileSync(join(folder, 'dist', 'index.js'), 'module.exports = {}')
        }
        const expected = builtinHashes(root, builtinPlugins, '1')
        assert.equal(verifyBuiltins(root, '1', expected).size, BUILTINS.length)
        assert.ok(!verifyBuiltins(root, '1', expected).has('ghostshell-extra'))
        assert.throws(() => verifyBuiltins(root, '2', expected))
        writeFileSync(join(root, BUILTINS[1], 'dist', 'index.js'), 'changed')
        assert.throws(() => verifyBuiltins(root, '1', expected), /mismatch/)
        assert.equal(verifyBuiltins(root, '1').size, BUILTINS.length)
    })
    it('fails closed for managed remnants, mixed, production, privileged, vault and unreadable configurations', () => {
        assert.ok(pluginRestriction(root, {}, false))
        assert.equal(pluginRestriction(root, { teamCatalog: {} }, true), '')
        for (const teamCatalog of [false, null, '', [], 0, { pin: 'pinned' }, { cached: {} }, { anchors: {} }]) {
            assert.ok(pluginRestriction(root, { teamCatalog }, true))
        }
        assert.equal(pluginRestriction(root, { profiles: [{ type: 'local' }] }, true), '')
        for (const config of [undefined, null, { encrypted: true }, { vault: {} }, { profiles: [{ type: 'ssh' }] },
            { profiles: [{ type: 'local', environment: 'prod' }] }, { nested: { runAsAdministrator: true } }, { managed: true }]) {
            assert.ok(pluginRestriction(root, config, true))
        }
        writeFileSync(join(root, 'enterprise-min-revision'), '1')
        assert.match(pluginRestriction(root, {}, true), /Managed/)
    })
    it('requires a positive main-process handshake before running modules and denies sensitive profile transitions', async () => {
        let calls = 0
        const permit = async () => { calls++; return true }
        assert.ok(await authorizeCompatibility(false, permit))
        assert.equal(calls, 0)
        assert.ok(await authorizeCompatibility(true, permit))
        assert.equal(calls, 1)
        for (const response of [undefined, null, false, 1, 'true', {}]) {
            assert.ok(!await authorizeCompatibility(true, async () => response))
        }
        assert.ok(!await authorizeCompatibility(true, async () => { throw new Error('unavailable') }))
        for (const profile of [{ type: 'ssh' }, { type: 'local', options: { runAsAdministrator: true } },
            { type: 'local', environment: 'prod' }, { type: 'local', id: 'gs-team:managed' }]) {
            assert.ok(!desktopProfileAllowed(profile, () => true))
            assert.ok(!desktopProfileAllowed(profile, () => undefined))
            assert.ok(!desktopProfileAllowed(profile, () => { throw new Error('unavailable') }))
            assert.ok(desktopProfileAllowed(profile, () => false))
        }
        assert.ok(desktopProfileAllowed({ type: 'local' }, () => true))
    })
    it('prevents substituting a bundled alias or an arbitrary install specification', () => {
        for (const name of ['ghostshell-core', 'tabby-settings', 'terminus-ssh', '../plugin', 'tabby-clickable-links', 'tabby-x@1', null]) {
            assert.equal(validPluginName(name), false)
        }
        for (const value of ['latest', '*', 'file:x', '1', null, '^1.0.0']) { assert.equal(validPluginVersion(value), false) }
    })
    it('authenticates the precise payload and rejects expired, downgraded and invalid approvals', () => {
        const [entry] = catalog()
        assert.equal(readCatalog(root).revision, 3)
        const file = join(dir, 'catalog.json')
        writeFileSync(file, readFileSync(file, 'utf8').replace('Fixture', 'changed'))
        assert.throws(() => readCatalog(root), /signature/)
        for (const overrides of [{ revision: 2 }, { expires: '2000-01-01' },
            { packages: [{ ...entry, capabilities: [] }] }, { packages: [{ ...entry, packageName: 'tabby-core' }] }]) {
            catalog(overrides)
            assert.throws(() => readCatalog(root))
        }
    })
    it('rejects changed or linked bundles', () => {
        const [entry] = catalog()
        const file = verifiedEntry(root, entry)
        writeFileSync(file, 'tamper')
        assert.throws(() => verifiedEntry(root, entry), /digest/)
        catalog()
        linkSync(file, join(user, 'linked'))
        assert.throws(() => verifiedEntry(root, entry), /link/)
    })
    it('commits only complete, verified generations and rechecks rollback and runtime policy', async () => {
        const [first, second] = catalog()
        const manager = new PluginManager()
        const active = () => selectedPlugins(readCatalog(root), readActivation(user, readCatalog(root)).active)
        await manager.install(user, first.packageName, first.version, {})
        assert.deepEqual(active(), [first])
        await manager.install(user, second.packageName, second.version, {})
        assert.deepEqual(active(), [second])
        await manager.rollback(user, {})
        assert.deepEqual(active(), [first])
        const before = readFileSync(join(user, activationFile), 'utf8')
        writeFileSync(verifiedEntry(root, second), 'changed')
        await assert.rejects(manager.rollback(user, {}))
        await assert.rejects(manager.install(user, second.packageName, second.version, {}))
        await assert.rejects(manager.uninstall(user, first.packageName, { vault: {} }))
        assert.equal(readFileSync(join(user, activationFile), 'utf8'), before)
        await manager.uninstall(user, first.packageName, {})
        assert.deepEqual(active(), [])
        writeFileSync(join(root, 'enterprise-root.pem'), 'invalid')
        await assert.rejects(manager.rollback(user, {}), /Managed/)
        await assert.rejects(manager.install(user, first.packageName, first.version, {}), /Managed/)
        await assert.rejects(manager.uninstall(user, first.packageName, {}), /Managed/)
    })
})
