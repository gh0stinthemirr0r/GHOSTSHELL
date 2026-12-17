#!/usr/bin/env node
/* eslint-disable @typescript-eslint/prefer-nullish-coalescing */
import { build as builder } from 'electron-builder'
import * as vars from './vars.mjs'
import { writeBuiltinHashes } from './builtin-integrity.mjs'
import { execFileSync } from 'child_process'
import { existsSync, cpSync, globSync } from 'node:fs'
import { resolve } from 'node:path'

const [mode, requestedVersion, ...unexpected] = process.argv.slice(2)
const preview = mode === '--unsigned-preview'
const version = vars.version
if (mode && (!preview || unexpected.length || !/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)-preview\.(?:0|[1-9]\d*)$/.test(requestedVersion ?? version))) {
    throw new Error('Use node scripts/build-windows.mjs [--unsigned-preview [X.Y.Z-preview.N]] with a preview VERSION')
}
if (requestedVersion && requestedVersion !== version) {
    throw new Error(`Preview version ${requestedVersion} differs from VERSION (${version}). Update VERSION and the bundled release notes, then run npm run sync-versions.`)
}
const output = resolve(process.env.GHOSTSHELL_BUILD_DIR || (preview ? 'dist/unsigned-preview-' + version : 'dist'))
const updateFeed = preview ? null : vars.updateFeedConfig
const arch = process.env.ARCH || process.arch
let runtimeFiles
if (preview) {
    // The resource editor's cache can resolve CSC_LINK even when signing is disabled.
    delete process.env.CSC_LINK
    delete process.env.WIN_CSC_LINK
    // Bundle the redistributable app-local so a clean workstation can run both
    // distributions. Generate the ZIP and its hashes only after this copy.
    const runtimePattern = 'Microsoft Visual Studio/*/*/VC/Redist/MSVC/*/' + arch + '/Microsoft.VC*.CRT'
    const installDirs = [process.env.ProgramFiles, process.env['ProgramFiles(x86)']].filter(Boolean)
    const candidates = installDirs.flatMap(cwd => globSync(runtimePattern, { cwd }).map(dir => resolve(cwd, dir)))
        .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
    const runtimeDir = process.env.GHOSTSHELL_VC_CRT_DIR || candidates.find(dir => existsSync(resolve(dir, 'vcruntime140.dll')))
    if (!runtimeDir || !['vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll'].every(name => existsSync(resolve(runtimeDir, name)))) {
        throw new Error('Install the matching Visual C++ redistributable files, or set GHOSTSHELL_VC_CRT_DIR to the architecture-specific Microsoft.VC*.CRT folder.')
    }
    runtimeFiles = [{ from: resolve(runtimeDir), to: '.', filter: ['*.dll'] }]
}

// Refresh the actual packaged entry points after webpack. Native plugin dependencies
// already installed by prepackage-plugins are retained.
for (const plugin of vars.builtinPlugins.filter(p => p !== 'ghostshell-web')) {
    const target = resolve('builtin-plugins', plugin)
    if (!existsSync(target)) { throw new Error('Missing staged plugin ' + plugin + '. Run prepackage-plugins first.') }
    cpSync(resolve(plugin, 'dist'), resolve(target, 'dist'), { recursive: true })
    cpSync(resolve(plugin, 'package.json'), resolve(target, 'package.json'))
}
const keypair = !preview && process.env.SM_KEYPAIR_ALIAS
const tufRoot = !preview && process.env.GHOSTSHELL_TUF_ROOT
if (updateFeed && (!tufRoot || !existsSync(tufRoot))) {
    throw new Error('A configured update feed requires GHOSTSHELL_TUF_ROOT pointing to its trusted initial root.json')
}

process.env.ARCH = process.env.ARCH || process.arch

console.log(preview ? 'Building unsigned Windows preview ' + version : 'Signing enabled: ' + !!keypair)

writeBuiltinHashes(vars.builtinPlugins, vars.version)

builder({
    dir: true,
    win: ['nsis', 'zip'],
    arm64: process.env.ARCH === 'arm64',
    config: {
        directories: { output },
        // App-local CRT is sufficient. The normal NSIS include conditionally installs
        // a machine-wide runtime when vc_redist.exe is present on the build worker.
        ...(runtimeFiles ? { extraFiles: runtimeFiles, nsis: { include: null } } : {}),
        extraMetadata: {
            version,
        },
        // GHOSTSHELL update feed (F-904): generic HTTPS provider when GHOSTSHELL_UPDATE_URL is set
        // null (not undefined): no feed configured means no app-update.yml, rather than one
        // guessed from a repository field
        publish: updateFeed ? [updateFeed] : null,
        forceCodeSigning: !preview && (!!keypair || !!process.env.GHOSTSHELL_PUBLISH || !!process.env.GHOSTSHELL_REQUIRE_AUTHENTICODE),
        ...(tufRoot ? { extraResources: ['builtin-plugins', 'extras', { from: '../docs/ghostshell', to: 'docs' }, { from: resolve(tufRoot), to: 'update-root.json' }] } : {}),
        win: {
            ...(preview ? { signExecutable: false } : {}),
            signtoolOptions: {
                certificateSha1: preview ? undefined : process.env.SM_CODE_SIGNING_CERT_SHA1_HASH,
                publisherName: preview ? undefined : process.env.SM_PUBLISHER_NAME,
                signingHashAlgorithms: ['sha256'],
                sign: keypair ? async function (configuration) {
                    console.log('Signing', configuration)
                    if (configuration.path) {
                        try {
                            const out = execFileSync('smctl', ['sign', '--keypair-alias', keypair, '--input', configuration.path])
                            if (out.toString().includes('FAILED')) {
                                throw new Error(out.toString())
                            }
                            console.log(out.toString())
                        } catch (e) {
                            console.error(`Failed to sign ${configuration.path}`)
                            if (e.stdout) {
                                console.error('stdout:', e.stdout.toString())
                            }
                            if (e.stderr) {
                                console.error('stderr:', e.stderr.toString())
                            }
                            console.error(e)
                            process.exit(1)
                        }
                    }
                } : undefined,
            },
        },
    },

    // Promotion follows verification of the final Authenticode, SBOM and detached signatures.
    publish: 'never',
}).then(() => {
    if (preview) {
        execFileSync(process.execPath, [resolve('scripts/release-evidence.mjs'), output, '--unsigned-preview', version], { stdio: 'inherit' })
    } else if (process.env.GHOSTSHELL_PUBLISH) {
        const dest = output
        const sign = [resolve('scripts/sign-release.mjs'), '--dist', dest]
        execFileSync(process.execPath, sign, { stdio: 'inherit' })
        execFileSync(process.execPath, [resolve('scripts/release-evidence.mjs'), dest], { stdio: 'inherit' })
        execFileSync(process.execPath, sign, { stdio: 'inherit' })
    }
}).catch(e => {
    console.error(e)
    process.exit(1)
})
