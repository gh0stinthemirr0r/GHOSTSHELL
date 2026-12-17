#!/usr/bin/env node
import { rebuild } from '@electron/rebuild'
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as path from 'path'
import * as vars from './vars.mjs'

import * as url from 'url'
const __dirname = url.fileURLToPath(new URL('.', import.meta.url))


if (process.platform === 'win32' || process.platform === 'linux') {
    process.env.ARCH = ((process.env.ARCH || process.arch) === 'arm') ? 'armv7l' : process.env.ARCH || process.arch
} else {
    process.env.ARCH ??= process.arch
}

/**
 * node-pty's binding.gyp requires MSVC's Spectre-mitigated libraries. When they are not
 * installed (common on developer machines), use node-pty's own N-API prebuilds instead:
 * they are ABI-independent and carry the same Microsoft-signed conpty.dll/OpenConsole.exe.
 * CI images with the full toolchain keep compiling from source.
 */
function hasSpectreMitigatedLibs () {
    if (process.platform !== 'win32') {
        return true
    }
    const vswhere = path.join(process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)', 'Microsoft Visual Studio', 'Installer', 'vswhere.exe')
    if (!fs.existsSync(vswhere)) {
        return false
    }
    try {
        const out = execFileSync(vswhere, ['-products', '*', '-requires', 'Microsoft.VisualStudio.Component.VC.Runtimes.x86.x64.Spectre', '-property', 'installationPath'], { encoding: 'utf-8' })
        return out.trim().length > 0
    } catch {
        return false
    }
}

const usePrebuiltPty = process.platform === 'win32' && (process.env.GHOSTSHELL_PREBUILT_PTY === '1' || !hasSpectreMitigatedLibs())
if (usePrebuiltPty) {
    console.info('node-pty: Spectre-mitigated MSVC libraries not found - using N-API prebuilds')
}

let lifecycles = []
let builds = []
for (let dir of ['app', 'ghostshell-core', 'ghostshell-local', 'ghostshell-ssh', 'ghostshell-terminal']) {
    const build = rebuild({
        buildPath: path.resolve(__dirname, '../' + dir),
        electronVersion: vars.electronVersion,
        arch: process.env.ARCH,
        force: true,
        ignoreModules: usePrebuiltPty ? ['node-pty'] : [],
    })
    build.catch(e => {
        console.error(e)
        process.exit(1)
    })
    builds.push(build)
    lifecycles.push([build.lifecycle, dir])
}

console.info('Building against Electron', vars.electronVersion)

for (let [lc, dir] of lifecycles) {
    lc.on('module-found', name => {
        console.info('Rebuilding', dir + '/' + name)
    })
}

await Promise.all(builds)

if (process.platform === 'win32') {
    const ptyDir = path.resolve(__dirname, '../app/node_modules/node-pty')
    if (usePrebuiltPty) {
        // Stage the prebuilds into build/Release so the packaged layout matches a source build
        const prebuilt = path.join(ptyDir, 'prebuilds', `win32-${process.env.ARCH}`)
        const release = path.join(ptyDir, 'build', 'Release')
        fs.mkdirSync(path.join(release, 'conpty'), { recursive: true })
        for (const f of ['conpty.node', 'conpty_console_list.node']) {
            fs.copyFileSync(path.join(prebuilt, f), path.join(release, f))
        }
        for (const f of ['conpty.dll', 'OpenConsole.exe']) {
            fs.copyFileSync(path.join(prebuilt, 'conpty', f), path.join(release, 'conpty', f))
        }
        console.info('node-pty: staged prebuilds into', release)
    } else {
        // node-gyp's clean step just wiped node-pty's bundled conpty.dll + OpenConsole.exe out of
        // build/Release; node-pty's own postinstall puts them back for the arch we're targeting
        execFileSync(process.execPath, ['scripts/post-install.js'], {
            cwd: ptyDir,
            env: { ...process.env, npm_config_arch: process.env.ARCH },
            stdio: 'inherit',
        })
    }
}
