import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'
import { launchPackaged } from './packaged-security.mjs'
import { makeWorkDir, opensshKey, sshKeygen, fwd, startServer } from '../../../vendor/interop/common.mjs'

const work = makeWorkDir()
const fixtures = []
const fingerprint = file => /SHA256:\S+/.exec(sshKeygen(['-lf', fwd(file + '.pub')]).stdout)[0]
const keys = {}
const cas = ['old', 'next'].map(name => opensshKey(work, 'ca-' + name, 'ed25519'))
const roots = cas.map(fingerprint)
const password = 'synthetic-hop-trust-only'
let app
try {
    await fs.writeFile(path.join(work, 'config.yaml'), JSON.stringify({ version: 7, recoverTabs: false }))
    for (const hop of ['bastion', 'destination']) {
        const key = keys[hop] = opensshKey(work, hop, 'ed25519')
        for (const [name, issuer, principal, valid] of [['old', 0, '127.0.0.1', '-1m:+1h'], ['next', 1, '127.0.0.1', '-1m:+1h'],
            ['wrong', 0, 'different.invalid', '-1m:+1h'], ['expired', 0, '127.0.0.1', '-2h:-1h']]) {
            sshKeygen(['-q', '-s', fwd(cas[issuer]), '-h', '-I', hop, '-z', hop === 'bastion' ? '17' : '27', '-n', principal, '-V', valid, fwd(key + '.pub')])
            await fs.copyFile(key + '-cert.pub', path.join(work, hop + '-' + name + '.pub'))
        }
    }
    const src = fileURLToPath(new URL('../../', import.meta.url))
    const packaged = process.argv[2]
    const exe = packaged ? path.resolve(packaged) : path.join(src, 'node_modules/electron/dist/electron.exe')
    app = await launchPackaged(exe, work, { ...process.env, GHOSTSHELL_DEV: packaged ? '' : '1', GHOSTSHELL_BUNDLED_PLUGINS_ONLY: '1',
        GHOSTSHELL_CONFIG_DIRECTORY: work, GHOSTSHELL_USER_DATA_DIRECTORY: path.join(work, 'profile') }, [...(packaged ? [] : [path.join(src, 'app')]), '--hidden'])
    const page = await app.firstWindow()
    await page.waitForFunction(() => !!document.querySelector('app-root:not(:has(.preload-logo))'), null, { timeout: 40000 })
    const evaluate = await app.isolated(page)
    const serve = async (hop, cert, allowForward = []) => {
        const server = await startServer({ hostKeys: [keys[hop]], hostCertificates: cert === 'raw' ? [] : [path.join(work, hop + '-' + cert + '.pub')], password, allowForward })
        fixtures.push(server)
        return server
    }
    const cases = [
        ['old/old CA', 'old', 'old', null],
        ['old/new CA overlap', 'old', 'next', null],
        ['new/old CA overlap', 'next', 'old', null],
        ['retired CA', 'next', 'old', 'destination'],
        ['wrong bastion principal', 'wrong', 'old', 'bastion'],
        ['wrong destination principal', 'old', 'wrong', 'destination'],
        ['expired bastion certificate', 'expired', 'old', 'bastion'],
        ['expired destination certificate', 'old', 'expired', 'destination'],
        ['revoked bastion serial', 'old', 'old', 'bastion'],
        ['revoked destination serial', 'old', 'old', 'destination'],
        ['changed bastion production pin', 'raw', 'raw', 'bastion'],
        ['changed destination production pin', 'raw', 'raw', 'destination'],
        ['raw pins', 'raw', 'raw', null],
        ['revoked rekey', 'old', 'old', null],
    ]
    const digest = async key => createHash('sha256').update(Buffer.from((await fs.readFile(key + '.pub', 'utf8')).split(' ')[1], 'base64')).digest('base64')
    const pins = { bastion: await digest(keys.bastion), destination: await digest(keys.destination) }
    for (const [label, bcert, dcert, rejection] of cases) {
        const target = await serve('destination', dcert)
        const jump = await serve('bastion', bcert, [target.port])
        const args = { label, ports: { bastion: jump.port, destination: target.port }, pins, roots, password,
            authorities: bcert === 'raw' ? '' : label === 'retired CA' ? roots[1] : roots.join('\n'),
            revoked: label.includes('serial') ? roots[0] + '#' + (rejection === 'bastion' ? '17' : '27') : '',
            changed: label.startsWith('changed') ? rejection : null, rekey: label === 'revoked rekey' }
        try {
            const result = await evaluate(async opts => {
                const { SSHTabComponent, PasswordStorageService } = require('ghostshell-ssh')
                const core = require('ghostshell-core')
                const { AuthenticatedSSHClient, SSHClient } = require('russh')
                const attempts = [], reads = [], prompts = [], messages = [], active = []
                const ssh = { trustedHostCAs: opts.authorities, revokedHostKeys: opts.revoked, verifyHostKeys: true, rejectChangedHostKeys: false }
                const logger = { debug() {}, info() {}, warn() {}, error() {} }
                const profiles = Object.fromEntries(['bastion', 'destination'].map(name => [name, {
                    id: name, type: 'ssh', environment: 'prod', name, options: { host: '127.0.0.1', port: opts.ports[name], user: name, auth: 'password',
                        algorithms: { kex: ['curve25519-sha256'], serverHostKey: ['ssh-ed25519'], cipher: ['aes256-ctr'], hmac: ['hmac-sha2-256'], compression: ['none'] },
                        privateKeys: [], forwardedPorts: [], securityPolicy: 'compatible', jumpHost: name === 'destination' ? 'bastion' : null },
                }]))
                const known = { typesFor: () => ['ssh-ed25519'], getFor: s => {
                    const name = s.port === opts.ports.bastion ? 'bastion' : 'destination'
                    return { digest: opts.changed === name ? 'obsolete pin' : opts.pins[name] }
                } }
                const translate = { instant: s => s }
                const injector = { get(token, fallback) {
                    if (token === core.LogService) return { create: () => logger }
                    if (token === core.ConfigService) return { store: { ssh, security: {} } }
                    if (token === PasswordStorageService) return { loadPassword: async (_profile, user) => { reads.push(user); return opts.password } }
                    if (token === core.TranslateService) return translate
                    if (token.name.includes('KnownHosts')) return known
                    if (fallback) return fallback
                    return { open() { prompts.push(token.name); throw Error('Unexpected dialog') }, error() {}, notice() {} }
                } }
                const tab = Object.assign(Object.create(SSHTabComponent.prototype), {
                    injector, translate, attachSessionHandler: (stream, callback) => stream.subscribe(callback),
                    startSpinner() {}, stopSpinner() {}, write: s => messages.push(s), notifications: { error() {} },
                    sshMultiplexer: { getMultiplexerKey: async p => p.id, getSession: () => null, addSession: (_k, s) => active.push(s) },
                    profilesService: { getProfiles: async () => Object.values(profiles), getConfigProxyForProfile: p => p },
                })
                const auth = SSHClient.prototype.authenticateWithPassword
                SSHClient.prototype.authenticateWithPassword = function (user, value) {
                    attempts.push(user)
                    return auth.call(this, user, value)
                }
                let error = '', revokedRekey = false
                try {
                    const inner = await tab.setupOneSession(injector, profiles.destination)
                    if (!(inner.ssh instanceof AuthenticatedSSHClient)) throw Error('Missing authenticated destination')
                    if (opts.rekey) {
                        const channel = await inner.ssh.activateChannel(await inner.ssh.openSessionChannel())
                        ssh.revokedHostKeys = opts.roots[0] + '#27'
                        const closed = new Promise(resolve => inner.ssh.disconnect$.subscribe(() => resolve(true)))
                        await channel.requestExec('rekey')
                        revokedRekey = await Promise.race([closed, new Promise(resolve => setTimeout(() => resolve(false), 6000))])
                    }
                } catch (e) { error = String(e.message || e) } finally {
                    SSHClient.prototype.authenticateWithPassword = auth
                    for (const s of active.reverse()) { await s.ssh?.disconnect().catch(() => {}) }
                }
                return { reads, attempts, prompts, error, revokedRekey, messages: messages.slice(-3) }
            }, args)
            const expected = rejection === 'bastion' ? [] : rejection === 'destination' ? ['bastion'] : ['bastion', 'destination']
            assert.deepEqual(result.reads, expected, label + ': ' + JSON.stringify(result))
            assert.deepEqual(result.attempts, expected, label + ': ' + JSON.stringify(result))
            assert.deepEqual(result.prompts, [], label + ': ' + JSON.stringify(result))
            assert.equal(Boolean(result.error), Boolean(rejection), label + ': ' + JSON.stringify(result))
            if (args.rekey) { assert.ok(result.revokedRekey, JSON.stringify(result)) }
            console.log('PASS', label, '| credentials released to', expected.join(', ') || 'neither hop')
        } finally { jump.stop(); target.stop() }
    }
} finally {
    fixtures.forEach(server => server.stop())
    await app?.close()
    await fs.rm(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 })
}
