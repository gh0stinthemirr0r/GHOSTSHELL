// Optional upstream parser fixtures only. Never run as part of a desktop install.
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const crate = 'ssh-key-0.7.0-rc.11'
const expected = 'f9a32fae177b74a22aa9c5b01bf7e68b33545be32d9e381e248058d2adc15ce3'
const destination = fileURLToPath(new URL('./ssh-key/tests/examples/', import.meta.url))
const digest = data => createHash('sha256').update(data).digest('hex')
async function download () {
    const response = await fetch('https://static.crates.io/crates/ssh-key/' + crate + '.crate')
    if (!response.ok) { throw new Error('Crate download failed with HTTP ' + response.status) }
    return Buffer.from(await response.arrayBuffer())
}
const bytes = process.argv[2] ? readFileSync(process.argv[2]) : await download()
if (digest(bytes) !== expected) { throw new Error('Unexpected archive digest') }

const scratch = mkdtempSync(join(tmpdir(), 'ghostshell-fixtures-'))
try {
    const archive = join(scratch, 'fixtures.crate')
    writeFileSync(archive, bytes, { flag: 'wx' })
    execFileSync('tar', ['-xf', archive, '-C', scratch, crate + '/tests/examples'])
    const source = join(scratch, crate, 'tests', 'examples')
    const files = readdirSync(source, { withFileTypes: true })
    if (files.length !== 62 || files.some(file => !file.isFile())) {
        throw new Error('Unexpected parser fixture layout')
    }
    mkdirSync(destination, { recursive: true })
    if (lstatSync(destination).isSymbolicLink()) { throw new Error('Unexpected directory link') }
    for (const { name } of files) {
        const target = join(destination, name)
        const data = readFileSync(join(source, name))
        if (existsSync(target)) {
            if (!lstatSync(target).isFile() || digest(readFileSync(target)) !== digest(data)) {
                throw new Error('Refusing to overwrite ' + name)
            }
        } else {
            writeFileSync(target, data, { flag: 'wx', mode: 0o600 })
        }
    }
    console.log('Verified', files.length, 'public ssh-key test fixtures. Never use them as credentials.')
} finally {
    rmSync(scratch, { recursive: true, force: true })
}
