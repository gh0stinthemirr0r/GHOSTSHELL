import * as path from 'path'
import * as fs from 'fs'
import * as semver from 'semver'
import * as childProcess from 'child_process'

process.env.ARCH = ((process.env.ARCH || process.arch) === 'arm') ? 'armv7l' : (process.env.ARCH || process.arch)

import * as url from 'url'
const __dirname = url.fileURLToPath(new URL('.', import.meta.url))

const electronInfo = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../node_modules/electron/package.json')))

// GHOSTSHELL versions come from the VERSION file (the upstream Tabby tags describe the
// fork base, not GHOSTSHELL releases). Nightlies append the short commit id.
export const upstreamBase = 'tabby@1.0.238'
export let version = fs.readFileSync(path.resolve(__dirname, '../VERSION'), 'utf-8').trim()
if (process.env.GHOSTSHELL_NIGHTLY) {
    const rev = childProcess.execSync('git rev-parse --short HEAD', { encoding: 'utf-8' }).trim()
    version = semver.inc(version, 'prerelease', 'nightly') + `.${rev}`
}

export const builtinPlugins = [
    'ghostshell-core',
    'ghostshell-settings',
    'ghostshell-terminal',
    'ghostshell-web',
    'ghostshell-community-color-schemes',
    'ghostshell-ssh',
    'ghostshell-serial',
    'ghostshell-telnet',
    'ghostshell-local',
    'ghostshell-electron',
    'ghostshell-plugin-manager',
    'ghostshell-linkifier',
    'ghostshell-auto-sudo-password',
    // GHOSTSHELL additions
    'ghostshell-themes',
    'ghostshell-fx',
    'ghostshell-ghostline',
    'ghostshell-power',
    'ghostshell-toolbox',
]

export const packagesWithDocs = [
    ['.', 'ghostshell-core'],
    ['terminal', 'ghostshell-terminal'],
    ['local', 'ghostshell-local'],
    ['settings', 'ghostshell-settings'],
]

// The browser build (web/, ghostshell-web-demo) is not part of the GHOSTSHELL desktop
// product; opt in with GHOSTSHELL_WITH_WEB=1.
export const allPackages = [
    ...builtinPlugins,
    ...(process.env.GHOSTSHELL_WITH_WEB ? ['web', 'ghostshell-web-demo'] : []),
]

export const bundledModules = [
    '@angular',
    '@ng-bootstrap',
]
export const electronVersion = electronInfo.version

// Update feed (F-904). The upstream Tabby build published to a keygen.sh account owned by
// the Tabby project; GHOSTSHELL uses a generic HTTPS feed configured per deployment.
// Without GHOSTSHELL_UPDATE_URL no feed is embedded and auto-update stays inactive.
export const updateFeedConfig = process.env.GHOSTSHELL_UPDATE_URL ? {
    provider: 'generic',
    url: process.env.GHOSTSHELL_UPDATE_URL,
    channel: process.env.GHOSTSHELL_UPDATE_CHANNEL ?? 'latest',
} : null
