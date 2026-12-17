// Windows loopback handshakes against a separate Win32-OpenSSH distribution.
// No service registration, user SSH config, login credentials or persistent keys.
import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import * as fs from 'node:fs'
import * as net from 'node:net'
import * as path from 'node:path'
import { once } from 'node:events'
import { opensshKey, makeWorkDir, fwd, sshKeygen, vendor } from './common.mjs'

const serverExe = process.argv[2]
if (!serverExe) { throw new Error('Supply the path to a verified independent sshd executable') }
const requireFromApp = createRequire(path.join(vendor, '../src/app/package.json'))
const binding = requireFromApp(process.argv[3] ? path.resolve(process.argv[3]) : 'russh')
const work = makeWorkDir()
let child
try {
    if (process.platform === 'win32') {
        const who = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' }).match(/"(S-1-[\d-]+)"\s*$/i)[1]
        execFileSync('icacls.exe', [work, '/inheritance:r', '/grant:r', '*' + who + ':(OI)(CI)F'])
    }
    const key = opensshKey(work, 'host', 'ed25519')
    const fingerprint = /SHA256:\S+/.exec(sshKeygen(['-lf', fwd(key + '.pub')]).stdout)[0]
    const reserve = net.createServer()
    reserve.listen(0, '127.0.0.1')
    await once(reserve, 'listening')
    const { port } = reserve.address()
    await new Promise(resolve => reserve.close(resolve))
    const conf = path.join(work, 'sshd_config')
    fs.writeFileSync(conf, [
        'ListenAddress 127.0.0.1', 'Port ' + port, 'HostKey "' + fwd(key) + '"', 'PidFile "' + fwd(path.join(work, 'pid')) + '"',
        'PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'PubkeyAuthentication no', 'AllowTcpForwarding no',
    ].join('\n') + '\n')
    child = spawn(serverExe, ['-D', '-e', '-f', conf], { windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] })
    await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Timed out awaiting OpenSSH')), 15000)
        let log = ''
        child.stderr.on('data', data => {
            log += data
            if (/server listening/i.test(log)) { clearTimeout(timer); resolve() }
        })
        child.once('error', error => { clearTimeout(timer); reject(error) })
        child.once('exit', code => { clearTimeout(timer); reject(new Error('sshd ' + code + ' ' + log)) })
    })
    for (const kex of ['mlkem768x25519-sha256', 'sntrup761x25519-sha512@openssh.com', 'curve25519-sha256']) {
        const transport = await binding.SshTransport.newSocket('127.0.0.1:' + port)
        const client = await binding.SSHClient.connect(transport, async host => host.fingerprint() === fingerprint,
            { preferred: { kex: [kex], key: ['ssh-ed25519'] }, connectionTimeoutSeconds: 8 })
        try {
            assert.equal((await client.negotiatedAlgorithms()).kex, kex)
            console.log('PASS OpenSSH server', kex, 'ssh-ed25519 pinned')
        } finally { await client.disconnect() }
    }
} finally {
    if (child && child.exitCode === null && !child.signalCode) {
        const stopped = once(child, 'exit')
        child.kill()
        await stopped
    }
    fs.rmSync(work, { recursive: true, force: true })
}
