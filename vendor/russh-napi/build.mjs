#!/usr/bin/env node
// Builds the installable npm package in ../russh-npm from this crate and lib/*.ts:
//   node build.mjs           release build (what the app ships)
//   node build.mjs --debug   faster unoptimised build, for working on the binding
//
// Build on the target platform. Package metadata lists binaries actually present.
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import * as url from 'url'

const here = path.dirname(url.fileURLToPath(import.meta.url))
const vendor = path.resolve(here, '..')
const out = path.join(vendor, 'russh-npm')
const target = path.join(vendor, 'target')
const debug = process.argv.includes('--debug')
// The app's own TypeScript and rxjs, so the build needs nothing downloaded.
const appSrc = path.resolve(vendor, '..', 'src')
const tsc = path.join(appSrc, 'node_modules', 'typescript', 'bin', 'tsc')

const hostTargets = {
    win32: { x64: 'win32-x64-msvc', arm64: 'win32-arm64-msvc' },
    darwin: { x64: 'darwin-x64', arm64: 'darwin-arm64' },
    linux: { x64: 'linux-x64-gnu', arm64: 'linux-arm64-gnu' },
}
const host = hostTargets[process.platform]?.[process.arch]
if (!host || (process.platform === 'linux' && !process.report.getReport().header.glibcVersionRuntime)) {
    throw new Error('Build on a supported native host (Windows MSVC, macOS or glibc Linux, x64 or arm64)')
}

const run = (cmd, args, cwd, env = process.env) => execFileSync(cmd, args, { cwd, stdio: 'inherit', env })

// Panic messages carry source paths; without remapping, the shipped binary would contain the
// builder's user name and folder layout.
const cargoHome = process.env.CARGO_HOME ?? path.join(os.homedir(), '.cargo')
const rustupHome = process.env.RUSTUP_HOME ?? path.join(os.homedir(), '.rustup')
const remap = [[cargoHome, '/cargo'], [rustupHome, '/rustup'], [vendor, '/vendor']]
const rustflags = remap.map(([from, to]) => `--remap-path-prefix=${from}=${to}`)
// A target folder of its own: changed flags would otherwise rebuild everything the test server
// and the other workspace builds share.
const packageTarget = path.join(target, 'package')
run('cargo', ['build', '-p', 'russh-napi', '--target-dir', packageTarget, ...debug ? [] : ['--release']], vendor, {
    ...process.env,
    // one flag per field, so paths with spaces stay whole
    CARGO_ENCODED_RUSTFLAGS: rustflags.join(String.fromCharCode(0x1f)),
})

fs.rmSync(path.join(out, 'lib'), { recursive: true, force: true })
fs.mkdirSync(path.join(out, 'lib'), { recursive: true })

const library = { win32: 'russh_napi.dll', linux: 'librussh_napi.so', darwin: 'librussh_napi.dylib' }[process.platform]
const dll = path.join(packageTarget, debug ? 'debug' : 'release', library)
fs.copyFileSync(dll, path.join(out, `russh.${host}.node`))

// tsconfig globs need forward slashes
const slashes = p => p.split(path.sep).join('/')
const tsconfig = path.join(target, 'tsconfig.russh-napi.json')
fs.writeFileSync(tsconfig, JSON.stringify({
    extends: slashes(path.join(here, 'tsconfig.json')),
    compilerOptions: {
        outDir: slashes(path.join(out, 'lib')),
        rootDir: slashes(path.join(here, 'lib')),
        baseUrl: slashes(here),
        paths: { rxjs: [slashes(path.join(appSrc, 'node_modules', 'rxjs'))] },
        types: [],
        newLine: 'lf',
    },
    include: [slashes(path.join(here, 'lib', '*.ts'))],
}, null, 2))
run(process.execPath, [tsc, '-p', tsconfig], here)

for (const f of ['native.js', 'native.d.ts']) {
    fs.copyFileSync(path.join(here, 'lib', f), path.join(out, 'lib', f))
}
fs.copyFileSync(path.join(here, 'LICENSE-2.0.txt'), path.join(out, 'LICENSE-2.0.txt'))
fs.copyFileSync(path.join(here, 'package-README.md'), path.join(out, 'README.md'))

const pkg = JSON.parse(fs.readFileSync(path.join(here, 'package.json'), 'utf-8'))
const published = {
    name: pkg.name,
    version: pkg.version,
    description: pkg.description,
    main: pkg.main,
    types: 'lib/index.d.ts',
    license: pkg.license,
    peerDependencies: pkg.peerDependencies,
    ghostshell: { ...pkg.ghostshell, platforms: fs.readdirSync(out).filter(name => /^russh\..+\.node$/.test(name)).map(name => name.slice(6, -5)).sort() },
}
fs.writeFileSync(path.join(out, 'package.json'), JSON.stringify(published, null, 2) + '\n')
console.log(`built ${published.name}@${published.version} into ${out}`)
