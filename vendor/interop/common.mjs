// Shared helpers for the interop checks: temporary key material, the test server, OpenSSH.
//
// Everything is written under a fresh directory in the system temp folder. Every OpenSSH
// command gets explicit files for its config, known hosts and identity, so nothing reads or
// writes the user's ~/.ssh or talks to their agent. The server only listens on 127.0.0.1.
import { spawn, spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import * as url from 'url'

export const here = path.dirname(url.fileURLToPath(import.meta.url))
export const vendor = path.resolve(here, '..')

// Git for Windows ships OpenSSH 10.5p1 (with the post-quantum methods); Windows' own
// OpenSSH 9.5 has none, so it is never used here.
export const gitUsrBin = process.env.GHOSTSHELL_OPENSSH_DIR ?? 'C:/Program Files/Git/usr/bin'
export const sshExe = path.join(gitUsrBin, 'ssh.exe')
export const sshKeygenExe = path.join(gitUsrBin, 'ssh-keygen.exe')
// OpenSSH's own SFTP server, which the test server can hand the sftp subsystem to
export const sftpServerExe = path.join(gitUsrBin, '..', 'lib', 'ssh', 'sftp-server.exe')

export function testServerExe () {
    for (const profile of ['release', 'debug']) {
        const p = path.join(vendor, 'target', profile, 'pq-testserver.exe')
        if (fs.existsSync(p)) {
            return p
        }
    }
    throw new Error('build the test server first: cargo build -p pq-testserver (in vendor/)')
}

// OpenSSH is an MSYS program; forward slashes keep its path handling simple.
export const fwd = p => p.split(path.sep).join('/')

export function makeWorkDir () {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'ghostshell-interop-'))
}

export function run (exe, args, options = {}) {
    const r = spawnSync(exe, args, { encoding: 'utf-8', timeout: 60000, ...options })
    return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', error: r.error }
}

export function sshKeygen (args) {
    const r = run(sshKeygenExe, args)
    if (r.status !== 0) {
        throw new Error(`ssh-keygen ${args.join(' ')} failed: ${r.stderr}`)
    }
    return r
}

/** Makes a key with OpenSSH's own ssh-keygen; never without -f, so ~/.ssh is untouched */
export function opensshKey (dir, name, type, bits) {
    const file = path.join(dir, name)
    sshKeygen(['-q', '-t', type, ...bits ? ['-b', String(bits)] : [], '-N', '', '-C', name, '-f', fwd(file)])
    return file
}

/** Makes an ML-DSA key type that OpenSSH 10.5 cannot make, with the test server's keygen */
export function testServerKey (dir, name, type) {
    const file = path.join(dir, name)
    const r = run(testServerExe(), ['keygen', '--type', type, '--out', file])
    if (r.status !== 0) {
        throw new Error(`keygen ${type} failed: ${r.stderr}`)
    }
    return file
}

export function publicKey (file) {
    const [type, blob] = fs.readFileSync(file + '.pub', 'utf-8').trim().split(/\s+/)
    return { type, blob }
}

/**
 * Starts the test server and resolves once it listens: { port, stop(), log() }.
 * `sftpRoot` serves the sftp subsystem with OpenSSH's sftp-server started in that folder;
 * `allowForward` lists the 127.0.0.1 ports direct-tcpip may reach.
 */
export function startServer ({ hostKeys, hostCertificates = [], authorizedKeys = [], password, sftpRoot, allowForward = [] }) {
    const args = ['serve']
    for (const k of hostKeys) {
        args.push('--host-key', k)
    }
    for (const cert of hostCertificates) { args.push('--host-cert', cert) }
    for (const k of authorizedKeys) {
        args.push('--authorized-key', k + '.pub')
    }
    if (password) {
        args.push('--password', password)
    }
    if (sftpRoot) {
        args.push('--sftp-server', sftpServerExe, '--sftp-root', fwd(sftpRoot))
    }
    for (const port of allowForward) {
        args.push('--allow-forward', String(port))
    }
    const child = spawn(testServerExe(), args, {
        // sftp-server needs Git's MSYS runtime, next to ssh.exe
        env: { ...process.env, RUST_LOG: process.env.RUST_LOG ?? 'warn', PATH: `${gitUsrBin};${process.env.PATH}` },
        stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', d => { stderr += d })
    return new Promise((resolve, reject) => {
        let stdout = ''
        child.stdout.on('data', d => {
            stdout += d
            const m = /LISTENING 127\.0\.0\.1:(\d+)/.exec(stdout)
            if (m) {
                resolve({
                    port: parseInt(m[1]),
                    stop: () => child.kill(),
                    log: () => stderr,
                })
            }
        })
        child.on('exit', code => reject(new Error(`test server exited (${code}): ${stderr}`)))
        setTimeout(() => reject(new Error('test server did not start')), 20000)
    })
}

/** Parses the test server's exec report into an object */
export function parseReport (text) {
    const out = {}
    for (const line of text.split(/\r?\n/)) {
        const m = /^([a-z-]+): (.*)$/.exec(line)
        if (m) {
            out[m[1]] = m[2]
        }
    }
    return out
}

/** Modification times of everything in the user's ~/.ssh, to show the checks left it alone */
export function userSshSnapshot () {
    const dir = path.join(os.homedir(), '.ssh')
    if (!fs.existsSync(dir)) {
        return {}
    }
    const out = {}
    for (const f of fs.readdirSync(dir)) {
        const st = fs.statSync(path.join(dir, f))
        out[f] = `${st.size}:${st.mtimeMs}`
    }
    return out
}

export function sameSnapshot (a, b) {
    return JSON.stringify(a) === JSON.stringify(b)
}

export class Results {
    constructor (title) {
        this.title = title
        this.rows = []
    }

    add (name, ok, detail = '') {
        this.rows.push({ name, ok, detail })
        console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  ' + detail : ''}`)
    }

    get failed () {
        return this.rows.filter(r => !r.ok)
    }

    finish (file) {
        const summary = `${this.title}: ${this.rows.length - this.failed.length}/${this.rows.length} passed`
        console.log(summary)
        if (file) {
            fs.writeFileSync(file, JSON.stringify({ title: this.title, summary, rows: this.rows }, null, 2))
        }
        return this.failed.length === 0
    }
}
