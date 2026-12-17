#!/usr/bin/env node
// Checks the fork's ML-DSA keys and signatures against OpenSSL 3.5 (shipped with Git for
// Windows), an implementation of FIPS 204 that shares no code with the RustCrypto ml-dsa crate.
//
// For each ML-DSA SSH key type, with a key made by the fork (and, for the OpenSSH 10.5 name,
// one made by ssh-keygen):
//   - OpenSSL derives the public key from the stored seed, and it must equal the key file's;
//   - a signature made by the fork (as SSHSIG) must verify in OpenSSL, using the construction
//     each draft defines (pure ML-DSA with an empty context, or the composite's message
//     representative with ML-DSA's context set to the label plus Ed25519);
//   - a signature made by OpenSSL, wrapped as SSHSIG, must verify in the fork, and must fail
//     once the message changes.
// This pins the key derivation, the encodings and the signing construction; it says nothing
// about other SSH implementations, which OpenSSH 10.5 does not have for these names.
//
// usage: node openssl-crosscheck.mjs [results.json]
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { Results, gitUsrBin, makeWorkDir, opensshKey, run, testServerExe, testServerKey } from './common.mjs'

const openssl = path.join(gitUsrBin, 'openssl.exe')
const results = new Results('ML-DSA against OpenSSL 3.5')
const work = makeWorkDir()
const version = run(openssl, ['version']).stdout.trim()
results.add('OpenSSL with ML-DSA found', /OpenSSL 3\.[5-9]/.test(version), version)

// --- SSH wire helpers
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }
const sshString = v => Buffer.concat([u32(v.length), Buffer.from(v)])
function readStrings (buf) {
    const out = []
    for (let o = 0; o + 4 <= buf.length;) {
        const n = buf.readUInt32BE(o)
        out.push(buf.subarray(o + 4, o + 4 + n))
        o += 4 + n
    }
    return out
}
function pemBody (text) {
    return Buffer.from(text.split(/\r?\n/).filter(l => l && !l.startsWith('-----')).join(''), 'base64')
}

/** { type, publicBlob, publicRaw, privateRaw } from an unencrypted OpenSSH private key file */
function parsePrivateKey (file) {
    const raw = pemBody(fs.readFileSync(file, 'utf-8'))
    let o = 'openssh-key-v1\0'.length
    const take = () => { const n = raw.readUInt32BE(o); const v = raw.subarray(o + 4, o + 4 + n); o += 4 + n; return v }
    take(); take(); take() // cipher, kdf, kdf options
    o += 4 // number of keys
    const publicBlob = take()
    const priv = take()
    const [type, publicRaw, privateRaw] = readStrings(priv.subarray(8))
    return { type: type.toString(), publicBlob, publicRaw, privateRaw }
}

// --- DER helpers for OpenSSL
const derLen = n => n < 0x80 ? Buffer.from([n]) : (() => {
    const b = []
    for (let v = n; v > 0; v >>= 8) b.unshift(v & 0xff)
    return Buffer.from([0x80 | b.length, ...b])
})()
const tlv = (tag, v) => Buffer.concat([Buffer.from([tag]), derLen(v.length), v])
const OID = {
    44: Buffer.from('0609608648016503040311', 'hex'),
    65: Buffer.from('0609608648016503040312', 'hex'),
    87: Buffer.from('0609608648016503040313', 'hex'),
    ed25519: Buffer.from('06032b6570', 'hex'),
}
const spki = (oid, raw) => tlv(0x30, Buffer.concat([tlv(0x30, oid), tlv(0x03, Buffer.concat([Buffer.from([0]), raw]))]))
const mldsaSeedKey = (oid, seed) => tlv(0x30, Buffer.concat([Buffer.from('020100', 'hex'), tlv(0x30, oid),
    tlv(0x04, Buffer.concat([Buffer.from([0x80, 0x20]), seed]))]))
const ed25519SeedKey = seed => tlv(0x30, Buffer.concat([Buffer.from('020100', 'hex'), tlv(0x30, OID.ed25519),
    tlv(0x04, tlv(0x04, seed))]))

let counter = 0
function write (data) {
    const p = path.join(work, `f${counter++}`)
    fs.writeFileSync(p, data)
    return p
}
function derivePublic (privateDer) {
    const r = run(openssl, ['pkey', '-inform', 'DER', '-in', write(privateDer), '-pubout', '-outform', 'DER'], { encoding: 'buffer' })
    return r.stdout
}
function opensslVerify (publicDer, message, signature, context) {
    const args = ['pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', write(publicDer), '-rawin',
        '-in', write(message), '-sigfile', write(signature)]
    if (context) args.push('-pkeyopt', `context-string:${context}`)
    return run(openssl, args).status === 0
}
function opensslSign (privateDer, message, context) {
    const out = path.join(work, `sig${counter++}`)
    const args = ['pkeyutl', '-sign', '-keyform', 'DER', '-inkey', write(privateDer), '-rawin', '-in', write(message), '-out', out]
    if (context) args.push('-pkeyopt', `context-string:${context}`)
    const r = run(openssl, args)
    if (r.status !== 0) throw new Error('openssl sign failed: ' + r.stderr)
    return fs.readFileSync(out)
}

// --- SSHSIG
const NAMESPACE = 'file'
function signedData (message) {
    const h = crypto.createHash('sha512').update(message).digest()
    return Buffer.concat([Buffer.from('SSHSIG'), sshString(NAMESPACE), sshString(''), sshString('sha512'), sshString(h)])
}
function armorSshsig (publicBlob, type, rawSignature) {
    const blob = Buffer.concat([Buffer.from('SSHSIG'), u32(1), sshString(publicBlob), sshString(NAMESPACE),
        sshString(''), sshString('sha512'), sshString(Buffer.concat([sshString(type), sshString(rawSignature)]))])
    const b64 = blob.toString('base64').match(/.{1,70}/g).join('\n')
    return `-----BEGIN SSH SIGNATURE-----\n${b64}\n-----END SSH SIGNATURE-----\n`
}
function forkSign (keyFile, message) {
    const inFile = write(message)
    const out = path.join(work, `fork${counter++}.sig`)
    const r = run(testServerExe(), ['sshsig-sign', '--key', keyFile, '--namespace', NAMESPACE, '--in', inFile, '--out', out])
    if (r.status !== 0) throw new Error('fork sign failed: ' + r.stderr)
    const raw = pemBody(fs.readFileSync(out, 'utf-8'))
    const strings = readStrings(raw.subarray(10))
    const [, sig] = readStrings(strings[4])
    return sig
}
function forkVerify (keyFile, message, armored) {
    const r = run(testServerExe(), ['sshsig-verify', '--public', keyFile + '.pub', '--namespace', NAMESPACE,
        '--in', write(message), '--signature', write(armored)])
    return r.status === 0
}

const PREFIX = Buffer.from('CompositeAlgorithmSignatures2025')
const LABEL = 'COMPSIG-MLDSA44-Ed25519-SHA512'
const representative = m => Buffer.concat([PREFIX, Buffer.from(LABEL), Buffer.from([0]), crypto.createHash('sha512').update(m).digest()])

const keys = [
    ['ssh-mldsa-44', testServerKey(work, 'k44', 'ssh-mldsa-44')],
    ['ssh-mldsa-65', testServerKey(work, 'k65', 'ssh-mldsa-65')],
    ['ssh-mldsa-87', testServerKey(work, 'k87', 'ssh-mldsa-87')],
    ['ssh-mldsa44-ed25519', testServerKey(work, 'kcomp', 'ssh-mldsa44-ed25519')],
    ['ssh-mldsa44-ed25519@openssh.com', testServerKey(work, 'kcomp-openssh-name', 'ssh-mldsa44-ed25519@openssh.com')],
    ['ssh-mldsa44-ed25519@openssh.com (made by ssh-keygen)', opensshKey(work, 'kcomp-openssh', 'mldsa44-ed25519')],
]

const message = Buffer.from('GHOSTSHELL OpenSSL cross-check\n')
const changed = Buffer.from('GHOSTSHELL OpenSSL cross-check!\n')
for (const [label, file] of keys) {
    try {
        const key = parsePrivateKey(file)
        const data = signedData(message)
        if (key.type.startsWith('ssh-mldsa-')) {
            const level = parseInt(key.type.slice('ssh-mldsa-'.length))
            const privateDer = mldsaSeedKey(OID[level], key.privateRaw)
            const derived = derivePublic(privateDer)
            results.add(`${label}: OpenSSL derives the same public key from the seed`,
                key.privateRaw.length === 32 && derived.subarray(-key.publicRaw.length).equals(key.publicRaw))
            const publicDer = spki(OID[level], key.publicRaw)
            results.add(`${label}: the fork's signature verifies in OpenSSL`, opensslVerify(publicDer, data, forkSign(file, message)))
            const theirs = opensslSign(privateDer, data)
            results.add(`${label}: OpenSSL's signature verifies in the fork`, forkVerify(file, message, armorSshsig(key.publicBlob, key.type, theirs)))
            results.add(`${label}: and fails for a changed message`, !forkVerify(file, changed, armorSshsig(key.publicBlob, key.type, theirs)))
        } else {
            const [mlSeed, edSeed] = [key.privateRaw.subarray(0, 32), key.privateRaw.subarray(32)]
            const [mlPub, edPub] = [key.publicRaw.subarray(0, 1312), key.publicRaw.subarray(1312)]
            const mlPrivate = mldsaSeedKey(OID[44], mlSeed)
            const edPrivate = ed25519SeedKey(edSeed)
            results.add(`${label}: OpenSSL derives the same ML-DSA-44 and Ed25519 public keys from the seeds`,
                key.privateRaw.length === 64 && derivePublic(mlPrivate).subarray(-1312).equals(mlPub) &&
                derivePublic(edPrivate).subarray(-32).equals(edPub))
            const sig = forkSign(file, message)
            const m = representative(data)
            results.add(`${label}: the fork's signature verifies in OpenSSL (both halves)`,
                sig.length === 2484 && opensslVerify(spki(OID[44], mlPub), m, sig.subarray(0, 2420), LABEL) &&
                opensslVerify(spki(OID.ed25519, edPub), m, sig.subarray(2420)))
            const theirs = Buffer.concat([opensslSign(mlPrivate, m, LABEL), opensslSign(edPrivate, m)])
            results.add(`${label}: OpenSSL's signature verifies in the fork`, forkVerify(file, message, armorSshsig(key.publicBlob, key.type, theirs)))
            results.add(`${label}: and fails for a changed message`, !forkVerify(file, changed, armorSshsig(key.publicBlob, key.type, theirs)))
            // a composite whose classical half is broken must fail, though ML-DSA alone verifies
            const halfBroken = Buffer.from(theirs)
            halfBroken[2420 + 5] ^= 1
            results.add(`${label}: a broken Ed25519 half fails the composite`, !forkVerify(file, message, armorSshsig(key.publicBlob, key.type, halfBroken)))
        }
    } catch (e) {
        results.add(label, false, String(e))
    }
}

fs.rmSync(work, { recursive: true, force: true })
process.exit(results.finish(process.argv[2]) ? 0 : 1)
