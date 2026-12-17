#!/usr/bin/env node
// The rebuilt binding (the npm package the app loads) as the client, the test server as the
// server, both on 127.0.0.1.
//
// For every key exchange the binding offers (including mlkem1024nistp384-sha384, which
// OpenSSH 10.5 lacks) and every host key type, the binding connects through the same
// SSHClient.connect() the app calls, verifies the host key in its callback, authenticates, runs
// a command, and checks negotiatedAlgorithms() against what the server says it negotiated.
// A server-initiated rekey must emit negotiatedAlgorithms$ and update the getter. Post-quantum
// user keys sign in, host key fingerprints match OpenSSH's, and the old binding's error
// strings and algorithm lists are compared with the new ones.
//
// usage: node binding-interop.mjs [package dir] [results.json]
//   package dir defaults to ../russh-npm; give src/app/node_modules/russh to test the copy
//   the app installed. The old npm 0.1.38 package can be named in GHOSTSHELL_OLD_RUSSH for the
//   comparison.
import { createRequire } from 'module'
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as net from 'net'
import * as path from 'path'
import {
    Results, fwd, makeWorkDir, opensshKey, parseReport, publicKey, run, sameSnapshot,
    sshKeygenExe, startServer, testServerKey, userSshSnapshot, vendor,
} from './common.mjs'

const packageDir = path.resolve(process.argv[2] ?? path.join(vendor, 'russh-npm'))
const resultsFile = process.argv[3]
const appModules = path.resolve(vendor, '..', 'src', 'app', 'node_modules')
// The package's peer dependency rxjs comes from the app, as it does in the product.
const requireFromApp = createRequire(path.join(appModules, 'noop.js'))
process.env.NODE_PATH = appModules
requireFromApp('module').Module._initPaths()
const russh = createRequire(path.join(packageDir, 'package.json'))('./lib/index.js')
const { firstValueFrom, filter, take, timeout } = requireFromApp('rxjs')

const results = new Results(`binding ${packageDir} against the test server`)
const before = userSshSnapshot()
const work = makeWorkDir()
console.log('work dir', work)
const PASSWORD = 'interop-' + Math.random().toString(36).slice(2)

// --- keys
const hostKeys = {
    'ssh-ed25519': opensshKey(work, 'host_ed25519', 'ed25519'),
    'ssh-mldsa44-ed25519@openssh.com': opensshKey(work, 'host_mldsa44_openssh', 'mldsa44-ed25519'),
    'ssh-mldsa44-ed25519': testServerKey(work, 'host_mldsa44_ietf', 'ssh-mldsa44-ed25519'),
    'ssh-mldsa-44': testServerKey(work, 'host_mldsa44', 'ssh-mldsa-44'),
    'ssh-mldsa-65': testServerKey(work, 'host_mldsa65', 'ssh-mldsa-65'),
    'ssh-mldsa-87': testServerKey(work, 'host_mldsa87', 'ssh-mldsa-87'),
    'ecdsa-sha2-nistp256': opensshKey(work, 'host_ecdsa256', 'ecdsa', 256),
    'ecdsa-sha2-nistp384': opensshKey(work, 'host_ecdsa384', 'ecdsa', 384),
    'ecdsa-sha2-nistp521': opensshKey(work, 'host_ecdsa521', 'ecdsa', 521),
    'rsa-sha2-512': opensshKey(work, 'host_rsa', 'rsa', 3072),
}
const userKeys = {
    'ssh-ed25519': opensshKey(work, 'user_ed25519', 'ed25519'),
    'ssh-mldsa44-ed25519@openssh.com': opensshKey(work, 'user_mldsa44_openssh', 'mldsa44-ed25519'),
    'ssh-mldsa44-ed25519': testServerKey(work, 'user_mldsa44_ietf', 'ssh-mldsa44-ed25519'),
    'ssh-mldsa-87': testServerKey(work, 'user_mldsa87', 'ssh-mldsa-87'),
}
// a loopback echo server for the port forwarding check, and a folder for SFTP
const echo = net.createServer(socket => socket.pipe(socket))
await new Promise(resolve => echo.listen(0, '127.0.0.1', resolve))
const echoPort = echo.address().port
const sftpRoot = path.join(work, 'sftp-root')
fs.mkdirSync(sftpRoot)

// a second server, reached through the first as a jump host
const target = await startServer({ hostKeys: [hostKeys['ssh-mldsa-87']], password: PASSWORD })
const server = await startServer({
    hostKeys: [...new Set(Object.values(hostKeys))],
    authorizedKeys: Object.values(userKeys),
    password: PASSWORD,
    sftpRoot,
    allowForward: [echoPort, target.port],
})
console.log('test server on port', server.port)

// --- algorithm lists
const kexList = russh.getSupportedKexAlgorithms()
const keyTypes = russh.getSupportedKeyTypes()
for (const name of ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com',
    'mlkem768nistp256-sha256', 'mlkem1024nistp384-sha384']) {
    results.add(`getSupportedKexAlgorithms() lists ${name}`, kexList.includes(name))
}
for (const name of ['ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519@openssh.com', 'ssh-mldsa-44', 'ssh-mldsa-65', 'ssh-mldsa-87']) {
    results.add(`getSupportedKeyTypes() lists ${name}`, keyTypes.includes(name))
}

// --- one connection
// OpenSSH's fingerprint: SHA-256 of the key blob, unpadded base64. ssh-keygen 10.5 prints it
// for the types it knows; for the others it is computed here the same way.
function computedFingerprint (file) {
    const digest = crypto.createHash('sha256').update(Buffer.from(publicKey(file).blob, 'base64')).digest('base64')
    return 'SHA256:' + digest.replace(/=+$/, '')
}

function expectedFingerprint (file) {
    const fromOpenSSH = /SHA256:\S+/.exec(run(sshKeygenExe, ['-l', '-f', fwd(file + '.pub')]).stdout)?.[0]
    if (fromOpenSSH && fromOpenSSH !== computedFingerprint(file)) {
        throw new Error(`the fingerprint computation disagrees with ssh-keygen for ${file}`)
    }
    return fromOpenSSH ?? computedFingerprint(file)
}

async function connect ({ kex, hostKey, acceptKey = true, ciphers, macs, compression }) {
    const seen = []
    const transport = await russh.SshTransport.newSocket(`127.0.0.1:${server.port}`)
    const client = await russh.SSHClient.connect(transport, async key => {
        seen.push({ algorithm: key.algorithm(), fingerprint: key.fingerprint(), base64: key.base64(), bytes: key.bytes() })
        return acceptKey
    }, {
        preferred: {
            kex: [kex],
            key: [hostKey],
            ...ciphers ? { ciphers } : {},
            ...macs ? { mac: macs } : {},
            ...compression ? { compression } : {},
        },
        connectionTimeoutSeconds: 30,
    })
    return { client, seen }
}

async function exec (authenticated, command) {
    const channel = await authenticated.activateChannel(await authenticated.openSessionChannel())
    const chunks = []
    channel.data$.subscribe(d => chunks.push(Buffer.from(d)))
    const closed = firstValueFrom(channel.closed$.pipe(timeout(30000)))
    await channel.requestExec(command)
    await closed
    return parseReport(Buffer.concat(chunks).toString('utf-8'))
}

function compare (name, negotiated, report, expect) {
    const problems = []
    const pairs = {
        kex: negotiated?.kex,
        'host-key': negotiated?.hostKey,
        cipher: negotiated?.cipherClientToServer,
        'mac-client-to-server': negotiated?.macClientToServer,
        'mac-server-to-client': negotiated?.macServerToClient,
        'compression-client-to-server': negotiated?.compressionClientToServer,
        'compression-server-to-client': negotiated?.compressionServerToClient,
    }
    for (const [key, value] of Object.entries(pairs)) {
        if (report[key] !== value) {
            problems.push(`${key}: binding says ${value}, server says ${report[key]}`)
        }
    }
    if (negotiated && negotiated.cipherServerToClient !== negotiated.cipherClientToServer) {
        problems.push('cipher differs between directions')
    }
    for (const [key, value] of Object.entries(expect)) {
        if (pairs[key] !== value) {
            problems.push(`${key} is ${pairs[key]}, expected ${value}`)
        }
    }
    results.add(name, problems.length === 0, problems.join('; ') || JSON.stringify(negotiated))
}

// 1. every key exchange the binding supports, each with a post-quantum and a classical host key
for (const kex of kexList.filter(k => k !== 'none')) {
    for (const hostKey of ['ssh-mldsa44-ed25519@openssh.com', 'ssh-ed25519']) {
        const name = `kex ${kex} / host key ${hostKey}`
        try {
            const { client, seen } = await connect({ kex, hostKey })
            const first = client.negotiatedAlgorithms()
            const fingerprintOk = seen.length === 1 && seen[0].algorithm === hostKey &&
                seen[0].fingerprint === expectedFingerprint(hostKeys[hostKey]) &&
                seen[0].base64 === publicKey(hostKeys[hostKey]).blob
            if (!fingerprintOk) {
                results.add(`${name}: host key callback`, false, JSON.stringify(seen.map(s => [s.algorithm, s.fingerprint])))
            }
            const auth = await client.authenticateWithPassword('tester', PASSWORD)
            if (!(auth instanceof russh.AuthenticatedSSHClient)) {
                throw new Error('password authentication failed')
            }
            const report = await exec(auth, 'report')
            compare(name, auth.negotiatedAlgorithms(), report, { kex, 'host-key': hostKey })
            if (JSON.stringify(first) !== JSON.stringify(auth.negotiatedAlgorithms())) {
                results.add(`${name}: same algorithms before and after authentication`, false)
            }
            await auth.disconnect()
        } catch (e) {
            results.add(name, false, String(e))
        }
    }
}

// 2. every host key type, with each post-quantum exchange the type matters most for
for (const [hostKey, file] of Object.entries(hostKeys)) {
    const kex = 'mlkem768x25519-sha256'
    const name = `host key ${hostKey} (kex ${kex})`
    try {
        const { client, seen } = await connect({ kex, hostKey })
        const wanted = hostKey.startsWith('rsa-') ? 'ssh-rsa' : hostKey
        const ok = seen.length === 1 && seen[0].algorithm === wanted &&
            seen[0].fingerprint === expectedFingerprint(file) && seen[0].base64 === publicKey(file).blob
        const auth = await client.authenticateWithPassword('tester', PASSWORD)
        const report = await exec(auth, 'report')
        compare(name, auth.negotiatedAlgorithms(), report, { 'host-key': hostKey })
        results.add(`${name}: algorithm, fingerprint and key match ssh-keygen`, ok,
            seen.map(s => `${s.algorithm} ${s.fingerprint}`).join())
        await auth.disconnect()
    } catch (e) {
        results.add(name, false, String(e))
    }
}

// 3. a refused host key stops the connection before authentication
try {
    await connect({ kex: 'sntrup761x25519-sha512', hostKey: 'ssh-mldsa44-ed25519@openssh.com', acceptKey: false })
    results.add('refused host key fails the connection', false, 'connected anyway')
} catch (e) {
    results.add('refused host key fails the connection', /UnknownKey/.test(String(e)), String(e))
}

// 4. a server-initiated rekey updates negotiatedAlgorithms() and emits negotiatedAlgorithms$
for (const kex of ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'mlkem768nistp256-sha256', 'mlkem1024nistp384-sha384']) {
    const name = `rekey with ${kex}`
    try {
        const { client } = await connect({ kex, hostKey: 'ssh-mldsa-87' })
        const auth = await client.authenticateWithPassword('tester', PASSWORD)
        const emitted = firstValueFrom(auth.negotiatedAlgorithms$.pipe(take(1), timeout(30000)))
        const before = auth.negotiatedAlgorithms()
        const report = await exec(auth, 'rekey')
        const after = await emitted
        const ok = after.kex === kex && JSON.stringify(after) === JSON.stringify(auth.negotiatedAlgorithms()) &&
            before?.kex === kex && report.command === 'rekey'
        results.add(name, ok, `emitted ${JSON.stringify(after)}`)
        // the connection keeps working on the new keys
        const again = await exec(auth, 'report')
        compare(`${name}: after the rekey`, auth.negotiatedAlgorithms(), again, { kex })
        await auth.disconnect()
    } catch (e) {
        results.add(name, false, String(e))
    }
}

// 5. post-quantum user keys sign in (the binding signs, the server verifies)
for (const [type, file] of Object.entries(userKeys)) {
    const name = `user key ${type}`
    try {
        const pair = await russh.KeyPair.parse(fs.readFileSync(file, 'utf-8'))
        const { client } = await connect({ kex: 'mlkem768x25519-sha256', hostKey: 'ssh-ed25519' })
        const auth = await client.authenticateWithKeyPair('tester', pair, null)
        if (!(auth instanceof russh.AuthenticatedSSHClient)) {
            throw new Error(`rejected: ${JSON.stringify(auth)}`)
        }
        const report = await exec(auth, 'report')
        results.add(name, pair.algorithm === type && report['client-auth'] === type, `server saw ${report['client-auth']}`)
        await auth.disconnect()
    } catch (e) {
        results.add(name, false, String(e))
    }
}

// 5b. keyboard-interactive, as the app drives it
try {
    const { client } = await connect({ kex: 'sntrup761x25519-sha512@openssh.com', hostKey: 'ssh-mldsa44-ed25519' })
    let state = await client.startKeyboardInteractiveAuthentication('tester')
    const prompts = state.state === 'infoRequest' ? state.prompts() : []
    state = await client.continueKeyboardInteractiveAuthentication([PASSWORD])
    const ok = state instanceof russh.AuthenticatedSSHClient
    const report = ok ? await exec(state, 'report') : {}
    results.add('keyboard-interactive authentication', ok && prompts.length === 1 && prompts[0].prompt === 'Password: ' &&
        prompts[0].echo === false && report.kex === 'sntrup761x25519-sha512@openssh.com', JSON.stringify(prompts))
    if (ok) await state.disconnect()

    const { client: wrong } = await connect({ kex: 'sntrup761x25519-sha512', hostKey: 'ssh-ed25519' })
    await wrong.startKeyboardInteractiveAuthentication('tester')
    const failed = await wrong.continueKeyboardInteractiveAuthentication(['not the password'])
    results.add('keyboard-interactive with a wrong answer fails', failed.state === 'failure', JSON.stringify(failed))
    await wrong.disconnect()
} catch (e) {
    results.add('keyboard-interactive authentication', false, String(e))
}

// 6. ciphers, MACs and compression as reported
for (const [cipher, mac] of [
    ['chacha20-poly1305@openssh.com', 'hmac-sha2-512-etm@openssh.com'],
    ['aes256-gcm@openssh.com', 'hmac-sha2-512-etm@openssh.com'],
    ['aes256-ctr', 'hmac-sha2-512-etm@openssh.com'],
    ['aes128-ctr', 'hmac-sha2-256'],
    ['aes192-cbc', 'hmac-sha1-etm@openssh.com'],
]) {
    const expectedMac = /gcm|chacha20/.test(cipher) ? '<implicit>' : mac
    const name = `cipher ${cipher}, MAC ${expectedMac}, compression zlib`
    try {
        const { client } = await connect({
            kex: 'sntrup761x25519-sha512', hostKey: 'ssh-ed25519',
            ciphers: [cipher], macs: [mac], compression: ['zlib'],
        })
        const auth = await client.authenticateWithPassword('tester', PASSWORD)
        const report = await exec(auth, 'report')
        compare(name, auth.negotiatedAlgorithms(), report, {
            cipher, 'mac-client-to-server': expectedMac, 'compression-client-to-server': 'zlib',
        })
        await auth.disconnect()
    } catch (e) {
        results.add(name, false, String(e))
    }
}

// 7. channels the app uses beyond exec: SFTP (against OpenSSH's sftp-server) and direct-tcpip
try {
    const { client } = await connect({ kex: 'mlkem768x25519-sha256', hostKey: 'ssh-mldsa44-ed25519@openssh.com' })
    const auth = await client.authenticateWithPassword('tester', PASSWORD)
    const sftp = await auth.activateSFTP(await auth.openSessionChannel())
    const payload = crypto.randomBytes(300 * 1024)
    const out = await sftp.open('upload.bin', russh.OPEN_WRITE | russh.OPEN_CREATE | russh.OPEN_TRUNCATE)
    await out.writeAll(new Uint8Array(payload))
    await out.shutdown()
    const onDisk = fs.readFileSync(path.join(sftpRoot, 'upload.bin'))
    const stat = await sftp.stat('upload.bin')
    const back = []
    const input = await sftp.open('upload.bin', russh.OPEN_READ)
    for (let chunk = await input.read(65536); chunk.length; chunk = await input.read(65536)) {
        back.push(Buffer.from(chunk))
    }
    await input.shutdown()
    await sftp.createDirectory('folder')
    await sftp.rename('upload.bin', 'folder/moved.bin')
    const listing = (await sftp.readDirectory('folder')).map(e => e.name)
    await sftp.removeFile('folder/moved.bin')
    await sftp.removeDirectory('folder')
    const left = fs.readdirSync(sftpRoot)
    await sftp.close()
    results.add('SFTP write, stat, read, mkdir, rename, list and remove (OpenSSH sftp-server)',
        onDisk.equals(payload) && stat.size === payload.length && Buffer.concat(back).equals(payload) &&
        listing.includes('moved.bin') && left.length === 0,
        `wrote ${onDisk.length} bytes, read ${Buffer.concat(back).length}, listed ${listing.join()}`)

    const channel = await auth.activateChannel(await auth.openTCPForwardChannel({
        addressToConnectTo: '127.0.0.1', portToConnectTo: echoPort, originatorAddress: '127.0.0.1', originatorPort: 40000,
    }))
    const sent = crypto.randomBytes(200 * 1024)
    const received = []
    let total = 0
    const done = new Promise(resolve => channel.data$.subscribe(d => {
        received.push(Buffer.from(d))
        total += d.length
        if (total >= sent.length) resolve()
    }))
    await channel.write(new Uint8Array(sent))
    await Promise.race([done, new Promise((_, reject) => setTimeout(() => reject(new Error('echo timed out')), 30000))])
    await channel.close()
    results.add('direct-tcpip forwarding carries data both ways', Buffer.concat(received).equals(sent), `${total} bytes echoed`)

    let refused = false
    try {
        await auth.openTCPForwardChannel({ addressToConnectTo: '127.0.0.1', portToConnectTo: 1, originatorAddress: '127.0.0.1', originatorPort: 40001 })
    } catch {
        refused = true
    }
    results.add('a forward the server refuses fails', refused)

    // a jump host, as the app opens one: a second session over a direct-tcpip channel
    const hop = await auth.openTCPForwardChannel({
        addressToConnectTo: '127.0.0.1', portToConnectTo: target.port, originatorAddress: '127.0.0.1', originatorPort: 40002,
    })
    const inner = await russh.SSHClient.connect(await russh.SshTransport.newSshChannel(hop.take()),
        async key => key.algorithm() === 'ssh-mldsa-87',
        { preferred: { kex: ['mlkem1024nistp384-sha384'], key: ['ssh-mldsa-87'] } })
    const innerAuth = await inner.authenticateWithPassword('tester', PASSWORD)
    const innerReport = await exec(innerAuth, 'report')
    compare('jump host: mlkem1024nistp384-sha384 inside mlkem768x25519-sha256', innerAuth.negotiatedAlgorithms(), innerReport,
        { kex: 'mlkem1024nistp384-sha384', 'host-key': 'ssh-mldsa-87' })
    await innerAuth.disconnect()
    await auth.disconnect()
} catch (e) {
    results.add('SFTP, port forwarding and jump host', false, String(e))
}

// 8. negotiation failures keep the message format the app parses
try {
    const transport = await russh.SshTransport.newSocket(`127.0.0.1:${server.port}`)
    await russh.SSHClient.connect(transport, async () => true, { preferred: { kex: ['made-up-kex@example.com'] } })
    results.add('no common key exchange is reported as NoCommonAlgo', false, 'connected')
} catch (e) {
    results.add('no common key exchange is reported as NoCommonAlgo', /NoCommonAlgo\s*\{\s*kind:\s*Kex/.test(String(e)), String(e).slice(0, 160))
}

server.stop()
target.stop()
echo.close()

// 9. the old binding: same error strings, and nothing it listed has gone
const oldDir = process.env.GHOSTSHELL_OLD_RUSSH
if (oldDir) {
    const old = createRequire(path.join(oldDir, 'package.json'))('./lib/index.js')
    for (const fn of ['getSupportedKexAlgorithms', 'getSupportedKeyTypes', 'getSupportedCiphers', 'getSupportedMACs', 'getSupportedCompressionAlgorithms']) {
        const missing = old[fn]().filter(x => !russh[fn]().includes(x))
        results.add(`${fn}() keeps every name the old binding listed`, missing.length === 0, missing.join(', '))
    }
    const missingExports = Object.keys(old).filter(k => !(k in russh))
    results.add('every export of the old binding is still there', missingExports.length === 0, missingExports.join(', '))

    const encrypted = opensshKey(work, 'encrypted_ed25519', 'ed25519')
    run(sshKeygenExe, ['-q', '-p', '-P', '', '-N', 'old-passphrase', '-f', fwd(encrypted)])
    const text = fs.readFileSync(encrypted, 'utf-8')
    for (const [label, passphrase] of [['no passphrase', undefined], ['wrong passphrase', 'wrong']]) {
        const outcome = async lib => {
            try {
                await lib.KeyPair.parse(text, passphrase)
                return 'parsed'
            } catch (e) {
                return String(e)
            }
        }
        const [a, b] = [await outcome(old), await outcome(russh)]
        results.add(`encrypted key, ${label}: same error as the old binding`, a === b, `${a} / ${b}`)
    }
    const good = await russh.KeyPair.parse(text, 'old-passphrase')
    results.add('encrypted key with the right passphrase parses', good.algorithm === 'ssh-ed25519')
    for (const bad of ['', 'ssh-ed25519 not-base64', 'nonsense']) {
        const outcome = lib => {
            try {
                return 'parsed ' + lib.parsePublicKey(bad).algorithm()
            } catch (e) {
                return String(e)
            }
        }
        results.add(`parsePublicKey(${JSON.stringify(bad)}): same result as the old binding`, outcome(old) === outcome(russh),
            `${outcome(old)} / ${outcome(russh)}`)
    }
}

const after = userSshSnapshot()
results.add('the user\'s ~/.ssh was not touched', sameSnapshot(before, after))
fs.rmSync(work, { recursive: true, force: true })
const ok = results.finish(resultsFile)
// native handles keep the event loop alive after the last disconnect
process.exit(ok ? 0 : 1)
