#!/usr/bin/env node
// OpenSSH 10.5 (Git for Windows) as the client, the vendored russh fork as the server.
//
// For every key exchange both sides support, OpenSSH connects with exactly that method
// (KexAlgorithms=<one>) and a pinned host key type (HostKeyAlgorithms=<one>, verified
// against a known_hosts file holding the server's keys), authenticates with a user key, and
// runs a command. The command's output is the server's report of what it negotiated, and
// OpenSSH's own -v log says what OpenSSH negotiated; both must name the requested method.
// This checks the shared key-exchange code and the host key encoding against OpenSSH itself.
//
// Then OpenSSH's ssh-keygen and the fork's ssh-key sign and verify each other's ML-DSA
// signatures (SSHSIG), which checks the composite signature in both directions.
//
// usage: node openssh-interop.mjs [results.json]
import * as fs from 'fs'
import * as path from 'path'
import {
    Results, fwd, makeWorkDir, opensshKey, parseReport, publicKey, run, sameSnapshot, sshExe,
    sshKeygen, startServer, testServerExe, userSshSnapshot,
} from './common.mjs'

const results = new Results('OpenSSH 10.5 client against the russh fork')
const before = userSshSnapshot()
const work = makeWorkDir()
console.log('work dir', work)

const version = run(sshExe, ['-V'])
results.add('OpenSSH client found', /OpenSSH_10\.5/.test(version.stderr), version.stderr.trim())

const supported = new Set(run(sshExe, ['-Q', 'kex']).stdout.split(/\r?\n/).filter(Boolean))
const serverKex = run(testServerExe(), ['list']).stdout.split(/\r?\n/)
    .filter(l => l.startsWith('kex ')).map(l => l.slice(4))

// host keys made by OpenSSH's ssh-keygen
const hostKeys = {
    'ssh-ed25519': opensshKey(work, 'host_ed25519', 'ed25519'),
    'ssh-mldsa44-ed25519@openssh.com': opensshKey(work, 'host_mldsa44_ed25519', 'mldsa44-ed25519'),
    'ecdsa-sha2-nistp256': opensshKey(work, 'host_ecdsa256', 'ecdsa', 256),
    'ecdsa-sha2-nistp384': opensshKey(work, 'host_ecdsa384', 'ecdsa', 384),
    'rsa-sha2-512': opensshKey(work, 'host_rsa', 'rsa', 3072),
}
const userKeys = {
    'ssh-ed25519': opensshKey(work, 'user_ed25519', 'ed25519'),
    'ssh-mldsa44-ed25519@openssh.com': opensshKey(work, 'user_mldsa44_ed25519', 'mldsa44-ed25519'),
}

const server = await startServer({
    hostKeys: [...new Set(Object.values(hostKeys))],
    authorizedKeys: Object.values(userKeys),
})
console.log('test server on port', server.port)

const emptyConfig = path.join(work, 'ssh_config')
fs.writeFileSync(emptyConfig, '')
const emptyKnownHosts = path.join(work, 'known_hosts_empty')
fs.writeFileSync(emptyKnownHosts, '')
const knownHosts = path.join(work, 'known_hosts')
fs.writeFileSync(knownHosts, [...new Set(Object.values(hostKeys))]
    .map(f => publicKey(f))
    .map(({ type, blob }) => `[127.0.0.1]:${server.port} ${type} ${blob}\n`).join(''))

function ssh ({ kex, hostKey, user = 'ssh-ed25519', command = 'report', extra = [] }) {
    const args = [
        '-F', fwd(emptyConfig),
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=yes',
        '-o', `UserKnownHostsFile=${fwd(knownHosts)}`,
        '-o', `GlobalKnownHostsFile=${fwd(emptyKnownHosts)}`,
        '-o', 'UpdateHostKeys=no',
        '-o', 'IdentitiesOnly=yes',
        '-o', 'IdentityAgent=none',
        '-o', `IdentityFile=${fwd(userKeys[user])}`,
        '-o', `PubkeyAcceptedAlgorithms=${user}`,
        '-o', 'PasswordAuthentication=no',
        '-o', 'KbdInteractiveAuthentication=no',
        '-o', 'ControlMaster=no',
        '-o', 'ControlPath=none',
        '-o', 'ConnectTimeout=20',
        '-o', `KexAlgorithms=${kex}`,
        '-o', `HostKeyAlgorithms=${hostKey}`,
        ...extra,
        '-v',
        '-p', String(server.port),
        'tester@127.0.0.1',
        command,
    ]
    const r = run(sshExe, args, { timeout: 60000 })
    const opensshKex = /debug1: kex: algorithm: (\S+)/.exec(r.stderr)?.[1]
    const opensshHostKey = /debug1: kex: host key algorithm: (\S+)/.exec(r.stderr)?.[1]
    const known = /debug1: Host '\[127\.0\.0\.1\]:\d+' is known and matches the (\S+) host key/.exec(r.stderr)?.[1]
    const c2s = /debug1: kex: client->server cipher: (\S+) MAC: (\S+) compression: (\S+)/.exec(r.stderr)
    return { ...r, report: parseReport(r.stdout), opensshKex, opensshHostKey, known, c2s }
}

function check (name, r, expect) {
    const problems = []
    if (r.status !== 0) {
        problems.push(`exit ${r.status}: ${r.stderr.split(/\r?\n/).filter(l => !l.startsWith('debug')).join(' | ').slice(0, 400)}`)
    }
    for (const [key, value] of Object.entries(expect)) {
        if (r.report[key] !== value) {
            problems.push(`server reported ${key}=${r.report[key]}, expected ${value}`)
        }
    }
    if (expect.kex && r.opensshKex !== expect.kex) {
        problems.push(`OpenSSH negotiated kex ${r.opensshKex}`)
    }
    if (expect['host-key'] && r.opensshHostKey !== expect['host-key']) {
        problems.push(`OpenSSH negotiated host key ${r.opensshHostKey}`)
    }
    if (!r.known) {
        problems.push('OpenSSH did not report a known_hosts match')
    }
    results.add(name, problems.length === 0, problems.length ? problems.join('; ') :
        `OpenSSH: kex ${r.opensshKex}, host key ${r.opensshHostKey} (known_hosts: ${r.known}), command ran`)
}

// 1. every key exchange OpenSSH 10.5 and the fork share, with a post-quantum and a classical
//    host key
const kexMethods = serverKex.filter(m => supported.has(m))
for (const kex of kexMethods) {
    for (const hostKey of ['ssh-mldsa44-ed25519@openssh.com', 'ssh-ed25519']) {
        const r = ssh({ kex, hostKey })
        check(`kex ${kex} / host key ${hostKey}`, r, { kex, 'host-key': hostKey, command: 'report' })
    }
}
const notTested = serverKex.filter(m => !supported.has(m))
console.log('the fork supports these, OpenSSH 10.5 does not:', notTested.join(', '))

// 2. every host key type, with the default post-quantum exchange
for (const hostKey of ['ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'rsa-sha2-512', 'rsa-sha2-256']) {
    const r = ssh({ kex: 'mlkem768x25519-sha256', hostKey })
    check(`host key ${hostKey} (kex mlkem768x25519-sha256)`, r, { 'host-key': hostKey })
}

// 3. user authentication with an OpenSSH-made ML-DSA key: OpenSSH signs, the fork verifies
for (const kex of ['mlkem768x25519-sha256', 'sntrup761x25519-sha512']) {
    const r = ssh({ kex, hostKey: 'ssh-mldsa44-ed25519@openssh.com', user: 'ssh-mldsa44-ed25519@openssh.com' })
    check(`user key ssh-mldsa44-ed25519@openssh.com (kex ${kex})`, r, {
        kex, 'client-auth': 'ssh-mldsa44-ed25519@openssh.com',
    })
}

// 4. a server-initiated rekey with each post-quantum exchange; the server holds the exit
//    status back until the new keys are in use, and OpenSSH's log shows both exchanges
for (const kex of kexMethods.filter(m => /mlkem|sntrup/.test(m))) {
    const r = ssh({ kex, hostKey: 'ssh-mldsa44-ed25519@openssh.com', command: 'rekey' })
    check(`rekey with ${kex}`, r, { kex, command: 'rekey' })
    const exchanges = [...r.stderr.matchAll(/debug1: kex: algorithm: (\S+)/g)].map(m => m[1])
    results.add(`OpenSSH completed 2 exchanges with ${kex}`,
        exchanges.length === 2 && exchanges.every(m => m === kex), exchanges.join(', '))
}

// 5. ciphers, MACs and compression, as reported by both sides
for (const [cipher, mac] of [
    ['chacha20-poly1305@openssh.com', 'hmac-sha2-256-etm@openssh.com'],
    ['aes256-gcm@openssh.com', 'hmac-sha2-256-etm@openssh.com'],
    ['aes128-gcm@openssh.com', 'hmac-sha2-256-etm@openssh.com'],
    ['aes256-ctr', 'hmac-sha2-512-etm@openssh.com'],
    ['aes192-ctr', 'hmac-sha2-256-etm@openssh.com'],
    ['aes128-ctr', 'hmac-sha2-512'],
    ['aes256-cbc', 'hmac-sha2-256'],
    ['aes128-cbc', 'hmac-sha1'],
]) {
    const r = ssh({
        kex: 'mlkem768x25519-sha256',
        hostKey: 'ssh-ed25519',
        extra: ['-o', `Ciphers=${cipher}`, '-o', `MACs=${mac}`, '-o', 'Compression=yes'],
    })
    const aead = /gcm|chacha20/.test(cipher)
    const expectedMac = aead ? '<implicit>' : mac
    check(`cipher ${cipher}, MAC ${expectedMac}, zlib@openssh.com`, r, {
        cipher,
        'mac-client-to-server': expectedMac,
        'mac-server-to-client': expectedMac,
        'compression-client-to-server': 'zlib@openssh.com',
        'compression-server-to-client': 'zlib@openssh.com',
    })
    if (r.c2s && (r.c2s[1] !== cipher || r.c2s[2] !== expectedMac)) {
        results.add(`OpenSSH's own view of ${cipher}`, false, r.c2s[0])
    }
}

// 6. a key the client does not know is refused (host key verification really happens)
{
    const stranger = opensshKey(work, 'host_stranger', 'mldsa44-ed25519')
    const other = await startServer({ hostKeys: [stranger], authorizedKeys: Object.values(userKeys) })
    const r = run(sshExe, [
        '-F', fwd(emptyConfig), '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', `UserKnownHostsFile=${fwd(knownHosts)}`, '-o', `GlobalKnownHostsFile=${fwd(emptyKnownHosts)}`,
        '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none', '-o', `IdentityFile=${fwd(userKeys['ssh-ed25519'])}`,
        '-o', 'HostKeyAlgorithms=ssh-mldsa44-ed25519@openssh.com', '-p', String(other.port),
        'tester@127.0.0.1', 'report',
    ])
    other.stop()
    results.add('unknown ML-DSA host key is refused by OpenSSH', r.status !== 0 && !/command: report/.test(r.stdout),
        r.stderr.split(/\r?\n/).filter(l => /Host key verification failed|No .* host key is known/.test(l)).join(' | '))
}

server.stop()

// 7. SSHSIG in both directions with an OpenSSH-made ML-DSA key
{
    const message = path.join(work, 'message.txt')
    fs.writeFileSync(message, 'GHOSTSHELL interop message\n')
    const key = userKeys['ssh-mldsa44-ed25519@openssh.com']

    sshKeygen(['-Y', 'sign', '-f', fwd(key), '-n', 'file', fwd(message)])
    const ours = run(testServerExe(), ['sshsig-verify', '--public', key + '.pub', '--namespace', 'file',
        '--in', message, '--signature', message + '.sig'])
    results.add('OpenSSH-made SSHSIG verifies with the fork', ours.status === 0, (ours.stdout + ours.stderr).trim())

    fs.writeFileSync(message + '.tampered', 'GHOSTSHELL interop message!\n')
    const tampered = run(testServerExe(), ['sshsig-verify', '--public', key + '.pub', '--namespace', 'file',
        '--in', message + '.tampered', '--signature', message + '.sig'])
    results.add('a changed message fails the fork\'s verification', tampered.status !== 0)

    const forkSig = path.join(work, 'message.fork.sig')
    const signed = run(testServerExe(), ['sshsig-sign', '--key', key, '--namespace', 'file', '--in', message, '--out', forkSig])
    const allowed = path.join(work, 'allowed_signers')
    const { type, blob } = publicKey(key)
    fs.writeFileSync(allowed, `tester@example ${type} ${blob}\n`)
    const theirs = run(sshKeygenExe(), ['-Y', 'verify', '-f', fwd(allowed), '-I', 'tester@example', '-n', 'file', '-s', fwd(forkSig)],
        { input: fs.readFileSync(message) })
    results.add('fork-made SSHSIG verifies with OpenSSH', signed.status === 0 && theirs.status === 0, (theirs.stdout + theirs.stderr).trim())
}

function sshKeygenExe () {
    return path.join(path.dirname(sshExe), 'ssh-keygen.exe')
}

const after = userSshSnapshot()
results.add('the user\'s ~/.ssh was not touched', sameSnapshot(before, after))
fs.rmSync(work, { recursive: true, force: true })
process.exit(results.finish(process.argv[2]) ? 0 : 1)
