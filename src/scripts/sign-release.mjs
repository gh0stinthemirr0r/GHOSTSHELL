#!/usr/bin/env node
// Signs a release: every installer and portable zip of the current version in dist/ gets an SSH
// signature (<file>.sig, ssh-keygen -Y sign) from the post-quantum hybrid release key
// (ML-DSA-44 + Ed25519), and the run only succeeds once ssh-keygen -Y verify has accepted every
// signature against release-signing/allowed_signers. Signing credentials are maintained outside this repository.
//
//   node scripts/sign-release.mjs                 sign dist/ghostshell-<version>-* and check them
//   node scripts/sign-release.mjs --verify-only   check the signatures that are already there
//
// Run --help for the options.
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import * as url from 'node:url'
import * as vars from './vars.mjs'

const here = path.dirname(url.fileURLToPath(import.meta.url))
const signingDir = path.resolve(here, '../../release-signing')
const PRINCIPAL = 'releases@ghostshell.app'
const NAMESPACE = 'ghostshell-release'
// releases are signed with a post-quantum hybrid only: OpenSSH 10.4 and 10.5 name it with the
// @openssh.com suffix, 10.6 and later without
const HYBRID_TYPES = ['ssh-mldsa44-ed25519@openssh.com', 'ssh-mldsa44-ed25519']

const USAGE = `usage: node scripts/sign-release.mjs [options]

  --verify-only        check the existing signatures, sign nothing
  --dist <dir>         where the release files are (default: dist)
  --version <version>  which release (default: ${vars.version}, from VERSION)
  --key <file>         the private key (default: ../release-signing/ghostshell-release); with
                       the key loaded in ssh-agent, the agent signs
  --signers <file>     the allowed_signers file to check against
                       (default: ../release-signing/allowed_signers)
  --hash sha256|sha512 the hash the signature covers (default: sha256, the one the website
                       computes and shows, so a browser checks the signature in the same pass)
  --keygen <file>      the ssh-keygen to use (default: GHOSTSHELL_SSH_KEYGEN, then Git for
                       Windows' C:/Program Files/Git/usr/bin/ssh-keygen.exe, then ssh-keygen)`

function fail (message) {
    console.error(`sign-release: ${message}`)
    process.exit(1)
}

function parseArgs (argv) {
    const options = {
        verifyOnly: false,
        dist: path.resolve(here, '../dist'),
        version: vars.version,
        key: process.env.GHOSTSHELL_RELEASE_KEY || path.join(signingDir, 'ghostshell-release'),
        signers: process.env.GHOSTSHELL_RELEASE_SIGNERS || path.join(signingDir, 'allowed_signers'),
        hash: 'sha256',
        keygen: process.env.GHOSTSHELL_SSH_KEYGEN ?? null,
    }
    const names = { '--dist': 'dist', '--version': 'version', '--key': 'key', '--signers': 'signers', '--hash': 'hash', '--keygen': 'keygen' }
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i]
        if (arg === '--help' || arg === '-h') {
            console.log(USAGE)
            process.exit(0)
        } else if (arg === '--verify-only') {
            options.verifyOnly = true
        } else if (names[arg]) {
            if (argv[i + 1] === undefined) {
                fail(`${arg} needs a value`)
            }
            options[names[arg]] = argv[++i]
        } else {
            fail(`unknown option ${arg}\n\n${USAGE}`)
        }
    }
    if (!['sha256', 'sha512'].includes(options.hash)) {
        fail('--hash is sha256 or sha512')
    }
    return options
}

/** Git for Windows' OpenSSH first: Windows' own (C:/Windows/System32/OpenSSH, 9.5) lacks the key type */
function findKeygen (chosen) {
    if (chosen) {
        if (chosen !== 'ssh-keygen' && !fs.existsSync(chosen)) {
            fail(`no ssh-keygen at ${chosen}`)
        }
        return chosen
    }
    const git = 'C:/Program Files/Git/usr/bin/ssh-keygen.exe'
    return process.platform === 'win32' && fs.existsSync(git) ? git : 'ssh-keygen'
}

// ssh-keygen from Git for Windows is an MSYS program, which reads forward slashes best
const forKeygen = file => path.resolve(file).replace(/\\/g, '/')

async function sha256Of (file) {
    const hash = createHash('sha256')
    for await (const chunk of fs.createReadStream(file)) {
        hash.update(chunk)
    }
    return hash.digest('hex')
}

/**
 * The environment for ssh-keygen. Git Bash gives a native program such as node the ssh-agent
 * socket as a Windows path (C:/Users/...), which ssh-keygen gets back unchanged and which can be
 * longer than a Unix socket name may be; its MSYS form (/tmp/...) works, so signing through the
 * agent does too.
 */
function keygenEnv (keygenPath) {
    const socket = process.env.SSH_AUTH_SOCK
    const cygpath = path.join(path.dirname(keygenPath), 'cygpath.exe')
    if (process.platform !== 'win32' || !socket || !/^[A-Za-z]:[\\/]/.test(socket) || !fs.existsSync(cygpath)) {
        return process.env
    }
    const converted = spawnSync(cygpath, ['-u', socket], { encoding: 'utf8', windowsHide: true })
    return converted.status === 0 && converted.stdout.trim() ? { ...process.env, SSH_AUTH_SOCK: converted.stdout.trim() } : process.env
}

const options = parseArgs(process.argv.slice(2))
const keygen = findKeygen(options.keygen)
const env = keygenEnv(keygen)
const run = (args, stdio) => {
    const result = spawnSync(keygen, args, { encoding: 'utf8', stdio, env, windowsHide: true })
    if (result.error) {
        fail(`could not run ${keygen}: ${result.error.message}`)
    }
    return result
}

// the public half tells which key this is, and whether this ssh-keygen knows its type
const pub = options.key.endsWith('.pub') ? options.key : `${options.key}.pub`
if (!fs.existsSync(pub)) {
    fail(`no public key at ${pub}`)
}
const [keyType, keyData] = fs.readFileSync(pub, 'utf8').trim().split(/\s+/)
if (!HYBRID_TYPES.includes(keyType)) {
    fail(`${pub} holds an ${keyType} key, not a post-quantum hybrid one; releases are signed with ${HYBRID_TYPES.join(' or ')}`)
}
const listed = run(['-l', '-f', forKeygen(pub)], ['ignore', 'pipe', 'pipe'])
if (listed.status !== 0) {
    fail(`${keygen} cannot read ${pub} (${listed.stderr.trim()}). Signing needs OpenSSH 10.4 or later with ML-DSA-44 + Ed25519 keys, such as Git for Windows' C:/Program Files/Git/usr/bin/ssh-keygen.exe; Windows' own OpenSSH 9.5 has none.`)
}
const fingerprint = listed.stdout.trim().split(/\s+/)[1]
// This historical key was readable by unrelated local accounts. Preserve verification
// of archived signatures and prevent future signing with this identity on any runner.
if (!options.verifyOnly && fingerprint === 'SHA256:wcsMR20+ZSY6dRrHBgco/FFH9pOnyjqRh8A5u2s+C0M') {
    fail('The historical 0.2.0 signer is verification-only. Select the enrolled replacement using --key and --signers.')
}

// allowed_signers must name this very key for the principal and the release namespace
if (!fs.existsSync(options.signers)) {
    fail(`no allowed_signers file at ${options.signers}`)
}
const entry = fs.readFileSync(options.signers, 'utf8').split(/\r?\n/).map(line => line.trim())
    .find(line => {
        const parts = line.split(/\s+/)
        return parts[0].split(',').includes(PRINCIPAL) && parts[1] === `namespaces="${NAMESPACE}"` && parts[2] === keyType && parts[3] === keyData
    })
if (!entry?.includes(` ${keyType} ${keyData}`)) {
    fail(`${options.signers} has no line for ${PRINCIPAL} with the key in ${pub}`)
}
if (!entry.includes(`namespaces="${NAMESPACE}"`)) {
    fail(`${options.signers} does not limit ${PRINCIPAL} to namespaces="${NAMESPACE}"`)
}

// the release files: ghostshell-<version>-setup-<arch>.exe|msi and ghostshell-<version>-portable-<arch>.zip
if (!fs.existsSync(options.dist)) {
    fail(`no ${options.dist} folder: build the release first (node scripts/build-windows.mjs)`)
}
const escaped = options.version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const pattern = new RegExp(`^ghostshell-${escaped}-(?:setup-[a-z0-9_]+\\.(?:exe|msi)|portable-[a-z0-9_]+\\.zip)$`, 'i')
const evidence = [`ghostshell-${options.version}-sbom.cdx.json`, `ghostshell-${options.version}-provenance.json`]
const files = fs.readdirSync(options.dist).filter(name => pattern.test(name) || evidence.includes(name)).sort()
if (!files.length) {
    fail(`no installer or portable zip for ${options.version} in ${options.dist}: build it first (node scripts/build-windows.mjs)`)
}
const sigOf = name => path.join(options.dist, `${name}.sig`)

if (!options.verifyOnly) {
    if (!fs.existsSync(options.key)) {
        fail(`no private key at ${options.key}`)
    }
    console.log(`Signing ${files.length} file(s) for ${options.version} with ${fingerprint} (${keyType}), namespace ${NAMESPACE}, ${options.hash}`)
    // ssh-keygen asks before overwriting a .sig; an old one belongs to an earlier build anyway
    for (const name of files) {
        fs.rmSync(sigOf(name), { force: true })
    }
    // one call for all files: a passphrase, if the key has one, is asked for once, on this terminal
    const signed = run(['-Y', 'sign', '-f', forKeygen(options.key), '-n', NAMESPACE, '-O', `hashalg=${options.hash}`, ...files.map(name => forKeygen(path.join(options.dist, name)))], 'inherit')
    if (signed.status !== 0) {
        for (const name of files) {
            fs.rmSync(sigOf(name), { force: true })
        }
        fail(`ssh-keygen -Y sign failed (exit ${signed.status}); no signature was kept`)
    }
}

// every signature is checked as a downloader would check it: the file on stdin
let failed = 0
for (const name of files) {
    const file = path.join(options.dist, name)
    if (!fs.existsSync(sigOf(name))) {
        console.error(`FAIL ${name}: no ${name}.sig`)
        failed++
        continue
    }
    const fd = fs.openSync(file, 'r')
    let checked
    try {
        checked = run(['-Y', 'verify', '-f', forKeygen(options.signers), '-I', PRINCIPAL, '-n', NAMESPACE, '-s', forKeygen(sigOf(name))], [fd, 'pipe', 'pipe'])
    } finally {
        fs.closeSync(fd)
    }
    const said = `${checked.stdout}${checked.stderr}`.trim().replace(/\s+/g, ' ')
    if (checked.status !== 0) {
        console.error(`FAIL ${name}: ${said}`)
        failed++
        continue
    }
    console.log(`ok   ${name} (${fs.statSync(file).size} bytes, sha256 ${await sha256Of(file)})`)
    console.log(`     ${name}.sig: ${said}`)
}
if (failed) {
    if (!options.verifyOnly) {
        for (const name of files) {
            fs.rmSync(sigOf(name), { force: true })
        }
        fail(`${failed} of ${files.length} signature(s) did not verify; the new signatures were removed`)
    }
    fail(`${failed} of ${files.length} signature(s) did not verify`)
}
console.log(options.verifyOnly
    ? `All ${files.length} signature(s) verify against ${options.signers}.`
    : `Signed and verified ${files.length} file(s). Publish each .sig next to its file (the website's assets/executable).`)
