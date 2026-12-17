// Run on the Windows packaging worker, after Authenticode and detached artifact signing.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import asar from '@electron/asar'
import { identifyAddons, identifyMappedDependency, mappedIndex } from './source-evidence.mjs'

const src = fileURLToPath(new URL('../', import.meta.url))
const dist = path.resolve(process.argv[2] || path.join(src, 'dist'))
const mode = process.argv[3]
const preview = mode === '--unsigned-preview'
const candidate = mode === '--candidate' || preview
const version = preview ? process.argv[4] : fs.readFileSync(path.join(src, 'VERSION'), 'utf8').trim()
if ((mode && !candidate) || (preview && !/^\d+\.\d+\.\d+-preview\.\d+$/.test(version || ''))) {
    throw new Error('Use release-evidence.mjs <output> [--candidate | --unsigned-preview <X.Y.Z-preview.N>]')
}
const arch = process.env.ARCH || process.arch
const stem = 'ghostshell-' + version
const files = [stem + '-setup-' + arch + '.exe', stem + '-portable-' + arch + '.zip']
const pin = process.env.SM_CODE_SIGNING_CERT_SHA1_HASH?.replace(/\s/g, '').toUpperCase()
const cargoTarget = { x64: 'x86_64-pc-windows-msvc', arm64: 'aarch64-pc-windows-msvc' }[arch]
if (process.platform !== 'win32' || !cargoTarget) { throw new Error('Evidence collection needs a supported Windows packaging worker') }
if (!candidate && !/^[A-F0-9]{40}$/.test(pin || '')) { throw new Error('Publication needs the expected Windows publisher certificate thumbprint') }
const windowsPowerShell = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0')
function windowsFileMetadata (command, file) {
    return JSON.parse(execFileSync(path.join(windowsPowerShell, 'powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command',
        "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $ErrorActionPreference = 'Stop'; " + command],
    { encoding: 'utf8', windowsHide: true, env: { ...process.env, PSModulePath: path.join(windowsPowerShell, 'Modules'), GHOSTSHELL_CHECK_ARTIFACT: file } }))
}
const signature = windowsFileMetadata(
    "$s=Get-AuthenticodeSignature -LiteralPath $env:GHOSTSHELL_CHECK_ARTIFACT; [pscustomobject]@{status=$s.Status.ToString(); thumbprint=$s.SignerCertificate.Thumbprint} | ConvertTo-Json -Compress",
    path.join(dist, files[0]))
if (preview && signature.status !== 'NotSigned') { throw new Error('Unsigned preview installer must report NotSigned') }
if (!candidate) {
    if (signature.status !== 'Valid' || signature.thumbprint !== pin) { throw new Error('Invalid Authenticode signature or unexpected Windows publisher') }
    execFileSync(process.execPath, [path.join(src, 'scripts/sign-release.mjs'), '--verify-only', '--dist', dist], { stdio: 'inherit' })
}

const components = new Map()
const bundlePackages = new Set()
function npmPackage (buf) {
    const p = JSON.parse(buf.toString())
    if (typeof p.name !== 'string' || typeof p.version !== 'string') { return }
    const purl = 'pkg:npm/' + p.name.replace('@', '%40') + '@' + p.version
    if (!components.has(purl)) { components.set(purl, { type: 'library', name: p.name, version: p.version, purl }) }
}
const res = path.join(dist, 'win-unpacked', 'resources')
const archive = path.join(res, 'app.asar')
if (preview) {
    if (JSON.parse(asar.extractFile(archive, 'package.json')).version !== version) {
        throw new Error('Packaged application version differs from the unsigned preview version')
    }
    const plugins = path.join(res, 'builtin-plugins')
    for (const plugin of fs.readdirSync(plugins, { withFileTypes: true }).filter(entry => entry.isDirectory())) {
        const manifest = JSON.parse(fs.readFileSync(path.join(plugins, plugin.name, 'package.json'), 'utf8'))
        if (manifest.version !== version) {
            throw new Error(`Bundled ${plugin.name} version ${manifest.version} differs from preview ${version}. Run npm run sync-versions before packaging.`)
        }
    }
    if (['update-root.json', 'app-update.yml'].some(name => fs.existsSync(path.join(res, name)))) {
        throw new Error('Unsigned preview contains an unexpected automatic update channel')
    }
    // Read the redistributed VC runtime and other app-local DLLs directly from the payload.
    const appDir = path.dirname(res)
    const dlls = windowsFileMetadata(`$files = @(Get-ChildItem -LiteralPath $env:GHOSTSHELL_CHECK_ARTIFACT -File -Filter '*.dll' | ForEach-Object {
        [pscustomobject]@{ name=$_.Name; version=$_.VersionInfo.FileVersion; supplier=$_.VersionInfo.CompanyName }
    }); ConvertTo-Json -InputObject $files -Compress`, appDir)
    for (const dll of dlls) {
        const ref = 'windows-file:' + dll.name
        components.set(ref, { type: 'file', name: dll.name, 'bom-ref': ref,
            ...(dll.version ? { version: dll.version } : {}),
            ...(dll.supplier ? { supplier: { name: dll.supplier } } : {}),
            hashes: [{ alg: 'SHA-256', content: await digest(path.join(appDir, dll.name)) }] })
    }
}
// Include libraries incorporated into webpack bundles even when the package
// metadata was intentionally omitted from the distribution.
const mappedSources = new Map()
const addonParents = new Map()
const resolvedSourceMapPackages = []
function mappedComponent (match, parent) {
    const purl = 'pkg:npm/' + match.name.replace('@', '%40') + '@' + match.version
    const properties = [
        { name: 'ghostshell:version-evidence', value: parent ? 'Complete source map matches the bundled xterm addon' :
            match.basis === 'xterm-addon-lock' ? 'Exact mapped files and xterm addon lockfile match the npm archive' :
                'Exact mapped files and the parent dependency range match the npm archive' },
        { name: 'ghostshell:source-archive-integrity', value: match.integrity },
        { name: 'ghostshell:mapped-source-count', value: String(match.count) },
        { name: 'ghostshell:mapped-source-index-sha256', value: match.sha256 },
    ]
    if (match.origin) { properties.push({ name: 'ghostshell:source-evidence', value: match.origin }) }
    components.set(purl, { type: 'library', name: match.name, version: match.version, purl, properties })
    resolvedSourceMapPackages.push({ source: match.prefix, purl, files: match.count, indexSha256: match.sha256 })
}
function bundledSources (buf, project) {
    const map = JSON.parse(buf.toString())
    if (project === path.join(src, 'ghostshell-terminal')) {
        for (const [key, parent] of identifyAddons(map)) {
            addonParents.set(key, parent)
            mappedComponent(parent, true)
        }
    }
    for (const [index, source] of (map.sources || []).entries()) {
        const relative = source.replace(/^webpack[^:]*:\/\/[^/]*\//, '')
        const packages = [...relative.matchAll(/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/?!]+)/g)]
        const last = packages.at(-1)
        if (!last) { continue }
        const start = last.index + (last[0].startsWith('/') ? 1 : 0)
        const dep = path.resolve(project, relative.slice(0, start) + 'node_modules/' + last[1], 'package.json')
        if (!fs.existsSync(dep) && typeof map.sourcesContent?.[index] === 'string') {
            const entries = mappedSources.get(dep) ?? new Map()
            entries.set(relative, createHash('sha256').update(map.sourcesContent[index]).digest('hex'))
            mappedSources.set(dep, entries)
        }
        if (dep.startsWith(path.resolve(src) + path.sep) && !bundlePackages.has(dep)) {
            bundlePackages.add(dep)
            if (fs.existsSync(dep)) { npmPackage(fs.readFileSync(dep)) }
        }
    }
}
for (const name of asar.listPackage(archive)) {
    const normalized = name.replace(/\\/g, '/').replace(/^\//, '')
    if (normalized === 'package.json' || /(?:^|\/)node_modules\/(?:@[^/]+\/)?[^/]+\/package\.json$/.test(normalized)) {
        npmPackage(asar.extractFile(archive, path.normalize(normalized)))
    }
    if (/^dist\/[^/]+\.js\.map$/.test(normalized)) {
        bundledSources(asar.extractFile(archive, path.normalize(normalized)), path.join(src, 'app'))
    }
}
function walk (dir) {
    for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
        const target = path.join(dir, f.name)
        if (f.isDirectory()) { walk(target) }
        else if (f.name === 'package.json') { npmPackage(fs.readFileSync(target)) }
    }
}
walk(path.join(res, 'builtin-plugins'))
for (const plugin of fs.readdirSync(path.join(res, 'builtin-plugins'))) {
    const map = path.join(res, 'builtin-plugins', plugin, 'dist/index.js.map')
    if (fs.existsSync(map)) { bundledSources(fs.readFileSync(map), path.join(src, plugin)) }
}
const runtime = JSON.parse(fs.readFileSync(path.join(src, 'node_modules/electron/package.json'), 'utf8'))
npmPackage(Buffer.from(JSON.stringify(runtime)))
const missingBundlePackages = []
// Third-party addons can contain another project's prebundled source map.
// Record these components even when their original manifests are unavailable.
for (const manifest of bundlePackages) {
    if (fs.existsSync(manifest)) { continue }
    const dep = path.relative(src, manifest)
    const parts = dep.split(path.sep)
    const name = parts.slice(parts.lastIndexOf('node_modules') + 1, -1).join('/')
    const ref = 'bundled-source:' + parts.join('/')
    const entries = [...(mappedSources.get(manifest) ?? [])]
    const prefix = parts.slice(1, -1).join('/')
    const verified = parts[0] === 'ghostshell-terminal' && identifyMappedDependency(prefix, entries, addonParents)
    if (verified) {
        mappedComponent(verified, false)
        continue
    }
    missingBundlePackages.push(dep)
    const properties = [{ name: 'ghostshell:version-evidence', value: 'No original manifest or exact source map and archive match. Version unverified.' }]
    if (entries.length) {
        properties.push({ name: 'ghostshell:mapped-source-count', value: String(entries.length) },
            { name: 'ghostshell:mapped-source-index-sha256', value: mappedIndex(entries) })
    }
    components.set(ref, { type: 'library', name, 'bom-ref': ref, properties })
}
const cargo = JSON.parse(execFileSync('cargo', ['metadata', '--locked', '--format-version', '1', '--manifest-path', path.join(src, '../vendor/Cargo.toml'), '--filter-platform', cargoTarget], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }))
const crate = cargo.packages.find(p => p.name === 'russh-napi')
const pending = [crate.id], visited = new Set()
while (pending.length) {
    const id = pending.pop()
    if (visited.has(id)) { continue }
    visited.add(id)
    const p = cargo.packages.find(row => row.id === id)
    const purl = 'pkg:cargo/' + p.name + '@' + p.version
    components.set(purl, { type: 'library', name: p.name, version: p.version, purl })
    const node = cargo.resolve.nodes.find(row => row.id === id)
    pending.push(...node.deps.filter(d => d.dep_kinds.some(k => k.kind !== 'dev')).map(d => d.pkg))
}
async function digest (file) {
    const hash = createHash('sha256')
    for await (const b of fs.createReadStream(file)) { hash.update(b) }
    return hash.digest('hex')
}
const save = (name, value) => fs.writeFileSync(path.join(dist, name), JSON.stringify(value, null, 2) + '\n')
const sbom = stem + '-sbom.cdx.json'
save(sbom, { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    metadata: { component: { type: 'application', name: 'GHOSTSHELL', version } },
    components: [...components.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, component]) => component) })
const subject = await Promise.all([...files, sbom].map(async name => ({ name, digest: { sha256: await digest(path.join(dist, name)) } })))
const sha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: src, encoding: 'utf8' }).trim()
const sourceStatus = execFileSync('git', ['status', '--porcelain'], { cwd: src, encoding: 'utf8' }).trim()
// Include modified and newly added first-party inputs without publishing local paths or source text.
function inputDigest (base, roots) {
    const hash = createHash('sha256')
    let count = 0
    function visit (name) {
        const file = path.join(base, name)
        if (!fs.existsSync(file)) { return }
        const info = fs.lstatSync(file)
        if (info.isSymbolicLink()) { return }
        if (info.isDirectory()) {
            for (const entry of fs.readdirSync(file).sort()) {
                if (!['node_modules','dist','typings','target','.git','coverage','access','data-private'].includes(entry)) { visit(path.join(name,entry)) }
            }
        } else if (info.isFile() && (/\.(ts|rs|c|h|toml|lock|jsx?|mjs|cjs|json|yaml|pug|scss|css|ps1|svg|html|png|ico|wasm|patch)$/.test(name) || name === 'VERSION')) {
            hash.update(JSON.stringify([name.split(path.sep).join('/'),createHash('sha256').update(fs.readFileSync(file)).digest('hex')]) + '\n')
            count++
        }
    }
    roots.sort().forEach(visit)
    return { files: count, sha256: hash.digest('hex') }
}
const inputs = {
    application: inputDigest(src, ['VERSION','package.json','yarn.lock','tsconfig.json','electron-builder.yml','webpack.plugin.config.mjs','app','patches','scripts',...fs.readdirSync(src).filter(f=>f.startsWith('ghostshell-'))]),
    native: inputDigest(path.resolve(src, '../vendor'), ['Cargo.lock','Cargo.toml','ssh-key', ...fs.readdirSync(path.resolve(src, '../vendor')).filter(f=>f.startsWith('russh'))]),
}
const name = stem + (candidate ? '-candidate-provenance.json' : '-provenance.json')
save(name, { _type: 'https://in-toto.io/Statement/v1', subject, predicateType: candidate ? 'https://ghostshell.app/release/candidate-build/v1' : 'https://ghostshell.app/release/build/v1', predicate: {
    inputs, electron: runtime.version, rootLockSha256: await digest(path.join(src, 'yarn.lock')),
    revision: sha, sourceTreeModified: Boolean(sourceStatus), platform: 'win32', arch, version, publisherThumbprint: signature.thumbprint || null, authenticodeStatus: signature.status, node: process.version,
    nativeBindingSha256: await digest(path.join(res, 'app.asar.unpacked/node_modules/russh/russh.win32-' + arch + '-msvc.node')),
    cargoLockSha256: await digest(path.join(src, '../vendor/Cargo.lock')), appLockSha256: await digest(path.join(src, 'app/yarn.lock')),
    unresolvedSourceMapPackages: missingBundlePackages,
    resolvedSourceMapPackages,
} })
if (preview) {
    const sums = subject.map(s => s.digest.sha256 + '  ' + s.name)
    sums.push(await digest(path.join(dist, name)) + '  ' + name)
    fs.writeFileSync(path.join(dist, stem + '-SHA256SUMS.txt'), sums.join('\n') + '\n')
    console.log('Created unsigned preview, SBOM, candidate provenance and SHA-256 checksums in', dist)
} else { console.log('Created', sbom, 'and', name, candidate ? 'for local candidate inspection.' : 'for final signing.') }
