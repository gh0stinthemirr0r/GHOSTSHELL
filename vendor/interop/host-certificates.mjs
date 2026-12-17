import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import * as path from 'node:path'
import * as fs from 'node:fs'
import { makeWorkDir, opensshKey, sshKeygen, startServer, fwd, vendor } from './common.mjs'

const binding = createRequire(path.join(vendor, '../src/app/package.json'))('russh')
const work = makeWorkDir()
try {
    const ca = opensshKey(work, 'ca', 'ed25519')
    const key = opensshKey(work, 'router', 'ed25519')
    const issuer = /SHA256:\S+/.exec(sshKeygen(['-lf', fwd(ca + '.pub')]).stdout)[0]
    const fingerprint = /SHA256:\S+/.exec(sshKeygen(['-lf', fwd(key + '.pub')]).stdout)[0]
    for (const [type, validity, expected] of [['host', '-1m:+1h', true], ['user', '-1m:+1h', false], ['host', '-2h:-1h', false]]) {
        sshKeygen(['-q', '-s', fwd(ca), '-I', 'fixture', '-z', '7', ...(type === 'host' ? ['-h'] : []), '-n', 'router.lab', '-V', validity, fwd(key + '.pub')])
        const server = await startServer({ hostKeys: [key], hostCertificates: [key + '-cert.pub'] })
        const certType = 'ssh-ed25519-cert-v01@openssh.com'
        try {
            const transport = await binding.SshTransport.newSocket('127.0.0.1:' + server.port)
            let observed = false
            const connection = binding.SSHClient.connect(transport, async presented => {
                observed = true
                assert.ok(presented.hostCertificate().startsWith(certType))
                assert.equal(presented.validateHostCertificate('router.lab', [issuer], []), expected)
                for (const revoked of [issuer, fingerprint, issuer + '#7']) {
                    assert.equal(presented.validateHostCertificate('router.lab', [issuer], [revoked]), false)
                }
                assert.equal(presented.validateHostCertificate('other.lab', [issuer], []), false)
                assert.equal(presented.validateHostCertificate('router.lab', [], []), false)
                return expected
            }, { preferred: { key: [certType] }, connectionTimeoutSeconds: 5 })
            if (expected) { await (await connection).disconnect() }
            else { await assert.rejects(connection) }
            assert.ok(observed)
            console.log('passed', type, validity)
        } finally { server.stop() }
    }
} finally { fs.rmSync(work, { recursive: true, force: true }) }
