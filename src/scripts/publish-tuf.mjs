#!/usr/bin/env node
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { access, mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { basename, dirname, join, resolve } from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const dep = createRequire(new URL('../app/package.json', import.meta.url))
const { canonicalize } = dep('@tufjs/canonical-json')
const { Metadata } = dep('@tufjs/models')
const roles = ['root', 'targets', 'snapshot', 'timestamp']
const json = value => Buffer.from(JSON.stringify(value, null, 2) + '\n')
const sha = bytes => createHash('sha256').update(bytes).digest('hex')
const meta = (version, bytes) => ({ version, length: bytes.length, hashes: { sha256: sha(bytes) } })

function publicEntry (key) {
    if (key.asymmetricKeyType !== 'ed25519') { throw new Error('TUF roles require Ed25519 keys') }
    const publicBytes = Buffer.from(key.export({ format: 'jwk' }).x, 'base64url')
    const model = { keytype: 'ed25519', scheme: 'ed25519', keyval: { public: publicBytes.toString('hex') } }
    return [sha(canonicalize(model)), model]
}

async function signRole (body, signers, configDir) {
    if (!Array.isArray(signers) || !signers.length) { throw new Error('Missing signers for ' + body._type) }
    const signatures = new Map()
    for (const filename of signers) {
        const pem = await readFile(resolve(configDir, filename))
        try {
            const key = createPrivateKey({ key: pem, format: 'pem', passphrase: process.env.GHOSTSHELL_TUF_KEY_PASSPHRASE })
            const [keyid] = publicEntry(createPublicKey(key))
            signatures.set(keyid, { keyid, sig: sign(null, Buffer.from(canonicalize(body)), key).toString('hex') })
        } finally { pem.fill(0) }
    }
    return { signed: body, signatures: [...signatures.values()] }
}

async function rootRoles (manifest, configDir) {
    const root = { consistent_snapshot: true, keys: {}, roles: {} }
    for (const role of roles) {
        const declaration = manifest.roles?.[role]
        if (!Array.isArray(declaration?.publicKeys) || !Number.isSafeInteger(declaration.threshold) ||
            declaration.threshold < 1 || declaration.threshold > declaration.publicKeys.length) { throw new Error('Invalid ' + role + ' threshold') }
        const keyids = []
        for (const filename of declaration.publicKeys) {
            const pem = await readFile(resolve(configDir, filename), 'utf8')
            if (!pem.trimStart().startsWith('-----BEGIN PUBLIC KEY-----')) { throw new Error('A role declaration must refer to a public PEM file') }
            const [id, key] = publicEntry(createPublicKey(pem))
            if (Object.hasOwn(root.keys, id)) { throw new Error('Use separate role keys and unique key IDs') }
            root.keys[id] = key
            keyids.push(id)
        }
        root.roles[role] = { keyids, threshold: declaration.threshold }
    }
    return root
}

async function signedTarget (file) {
    const hash = createHash('sha256')
    let length = 0
    for await (const chunk of createReadStream(file)) { hash.update(chunk); length += chunk.length }
    if (!length) { throw new Error('Cannot publish an empty installer') }
    return { length, hashes: { sha256: hash.digest('hex') } }
}

/** Assemble an immutable, local metadata snapshot. Explicit --previous is the publisher's
 * last authenticated metadata set, including every versioned root needed by old clients. */
export async function publishTuf (manifestFile, output, previous) {
    const configDir = dirname(resolve(manifestFile))
    const manifest = JSON.parse(await readFile(manifestFile, 'utf8'))
    const bootstrap = ['init','bootstrap'].includes(manifest.operation)
    if (!['init','bootstrap','rotate','release'].includes(manifest.operation) || bootstrap === !!previous) {
        throw new Error('Choose init for the first feed or supply the previous metadata directory for release/rotate')
    }
    output = resolve(output)
    try { await access(output); throw new Error('Output directory already exists') } catch (err) { if (err.code !== 'ENOENT') { throw err } }
    const now = Date.now()
    const header = (role, version) => {
        const expiry = Date.parse(manifest.expires?.[role])
        if (!Number.isFinite(expiry) || expiry <= now) { throw new Error('A future expiry is required for ' + role) }
        return { _type: role, spec_version: '1.0.31', version, expires: new Date(expiry).toISOString().replace(/\.\d{3}Z$/, 'Z') }
    }
    const files = new Map()
    let trustedRoot, priorRoot, version = 1
    if (previous) {
        previous = resolve(previous)
        priorRoot = JSON.parse(await readFile(join(previous, 'root.json'), 'utf8'))
        trustedRoot = Metadata.fromJSON('root', priorRoot)
        trustedRoot.verifyDelegate('root', trustedRoot)
        if (!priorRoot.signed.consistent_snapshot) { throw new Error('Prior feed must use consistent snapshots') }
        const priorNames = await readdir(previous)
        if (!priorNames.includes('timestamp.json') && priorNames.some(n => /^\d+\.(snapshot|targets)\.json$/.test(n))) {
            throw new Error('Incomplete prior metadata set')
        }
        if (priorNames.includes('timestamp.json')) {
            const priorTimestamp = JSON.parse(await readFile(join(previous, 'timestamp.json'), 'utf8'))
            trustedRoot.verifyDelegate('timestamp', Metadata.fromJSON('timestamp', priorTimestamp))
            const snapshotRef = priorTimestamp.signed.meta['snapshot.json']
            const snapshotBytes = await readFile(join(previous, snapshotRef.version + '.snapshot.json'))
            if (snapshotRef.length !== snapshotBytes.length || snapshotRef.hashes.sha256 !== sha(snapshotBytes)) { throw new Error('Prior snapshot digest mismatch') }
            const priorSnapshot = JSON.parse(snapshotBytes)
            trustedRoot.verifyDelegate('snapshot', Metadata.fromJSON('snapshot', priorSnapshot))
            const targetsRef = priorSnapshot.signed.meta['targets.json']
            const targetBytes = await readFile(join(previous, targetsRef.version + '.targets.json'))
            if (targetsRef.length !== targetBytes.length || targetsRef.hashes.sha256 !== sha(targetBytes)) { throw new Error('Prior targets digest mismatch') }
            trustedRoot.verifyDelegate('targets', Metadata.fromJSON('targets', JSON.parse(targetBytes)))
            version = Math.max(priorTimestamp.signed.version, snapshotRef.version, targetsRef.version) + 1
        }
        for (const filename of priorNames) {
            if (/^\d+\.(?:root|snapshot|targets)\.json$/.test(filename)) { files.set(filename, await readFile(join(previous, filename))) }
        }
        const oldAnchor = files.get(priorRoot.signed.version + '.root.json')
        if (!oldAnchor || canonicalize(JSON.parse(oldAnchor)) !== canonicalize(priorRoot)) { throw new Error('Previous root and its numbered archive differ') }
    }
    if (manifest.operation === 'release') {
        if (Date.parse(priorRoot.signed.expires) <= now) { throw new Error('Rotate the expired root before publishing') }
        if (manifest.roles || manifest.signers?.root) { throw new Error('Use rotate to change root roles') }
        files.set('root.json', json(priorRoot))
    } else {
        const rootVersion = (priorRoot?.signed.version ?? 0) + 1
        const body = { ...header('root', rootVersion), ...await rootRoles(manifest, configDir) }
        const root = await signRole(body, manifest.signers?.root, configDir)
        const next = Metadata.fromJSON('root', root)
        next.verifyDelegate('root', next)
        if (trustedRoot) { trustedRoot.verifyDelegate('root', next) }
        trustedRoot = next
        files.set('root.json', json(root))
        files.set(rootVersion + '.root.json', json(root))
    }
    if (manifest.operation !== 'bootstrap') {
        const targets = {}
        if (!Array.isArray(manifest.installers) || !manifest.installers.length) { throw new Error('List at least one installer and its pinned SHA-256') }
        for (const candidate of manifest.installers) {
            const name = basename(candidate.file)
            if (!/^ghostshell-\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?-setup-(?:x64|ia32|arm64)\.exe$/.test(name) || Object.hasOwn(targets, name)) {
                throw new Error('Expected a unique Windows GHOSTSHELL installer filename')
            }
            const target = await signedTarget(resolve(configDir, candidate.file))
            if (candidate.sha256 !== target.hashes.sha256) { throw new Error('Installer differs from its approved SHA-256: ' + name) }
            targets[name] = target
        }
        const signedMetadata = async (role, extra) => {
            const envelope = await signRole({ ...header(role, version), ...extra }, manifest.signers?.[role], configDir)
            trustedRoot.verifyDelegate(role, Metadata.fromJSON(role, envelope))
            const bytes = json(envelope)
            files.set(role === 'timestamp' ? 'timestamp.json' : version + '.' + role + '.json', bytes)
            return meta(version, bytes)
        }
        const targetRef = await signedMetadata('targets', { targets })
        const snapshotRef = await signedMetadata('snapshot', { meta: { 'targets.json': targetRef } })
        await signedMetadata('timestamp', { meta: { 'snapshot.json': snapshotRef } })
    }

    await mkdir(dirname(output), { recursive: true })
    const stage = await mkdtemp(join(dirname(output), '.tuf-publisher-'))
    try {
        for (const [filename, bytes] of files) { await writeFile(join(stage, filename), bytes, { flag: 'wx' }) }
        await rename(stage, output)
    } finally { await rm(stage, { recursive: true, force: true }) }
    return { metadata: manifest.operation === 'bootstrap' ? null : version, root: trustedRoot.signed.version,
        targets: (manifest.installers ?? []).map(entry => basename(entry.file)) }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const [manifest, output, previous, ...extra] = process.argv.slice(2)
    if (!manifest || !output || extra.length) {
        console.error('Usage: node scripts/publish-tuf.mjs MANIFEST.json NEW_METADATA_DIRECTORY [PREVIOUS_METADATA_DIRECTORY]')
        process.exitCode = 2
    } else {
        try { console.log(JSON.stringify(await publishTuf(manifest, output, previous))) } catch (error) {
            console.error(error.message)
            process.exitCode = 1
        }
    }
}
