#!/usr/bin/env node
// Stamp the version from VERSION (or vars.version for nightlies) into the app and every
// plugin package.json, so About, the plugin list and the installers agree.
import fs from 'node:fs'
import path from 'node:path'
import * as url from 'node:url'
import * as vars from './vars.mjs'

const root = path.resolve(url.fileURLToPath(new URL('.', import.meta.url)), '..')
const packages = ['app', ...vars.builtinPlugins, 'ghostshell-web-demo']
for (const pkg of packages) {
    const file = path.join(root, pkg, 'package.json')
    if (!fs.existsSync(file)) {
        continue
    }
    const text = fs.readFileSync(file, 'utf-8')
    const updated = text.replace(/("version"\s*:\s*")[^"]*(")/, `$1${vars.version}$2`)
    if (updated !== text) {
        fs.writeFileSync(file, updated)
        console.log(`${pkg}: ${vars.version}`)
    }
}
