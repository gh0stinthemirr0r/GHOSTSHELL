#!/usr/bin/env node
import { rebuild } from '@electron/rebuild'
import sh from 'shelljs'
import path from 'node:path'
import fs from 'node:fs'
import * as vars from './vars.mjs'
import log from 'npmlog'

import * as url from 'url'
const __dirname = url.fileURLToPath(new URL('.', import.meta.url))


let target = path.resolve(__dirname, '../builtin-plugins')
sh.mkdir('-p', target)
fs.writeFileSync(path.join(target, 'package.json'), '{}')
sh.cd(target)
for (const plugin of vars.builtinPlugins) {
    if (plugin === 'ghostshell-web') {
        continue
    }
    log.info('install', plugin)
    sh.mkdir('-p', plugin)
    for (const name of ['dist', 'package.json', 'yarn.lock', 'patches']) {
        const source = path.join('..', plugin, name)
        if (fs.existsSync(source)) {
            fs.cpSync(source, path.join(plugin, name), { recursive: true })
        }
    }
    sh.cd(plugin)
    sh.exec(`yarn install --force --production`, { fatal: true })


    log.info('rebuild', 'native')
    if (fs.existsSync('node_modules')) {
        await rebuild({
            buildPath: path.resolve('.'),
            electronVersion: vars.electronVersion,
            arch: process.env.ARCH ?? process.arch,
            force: true,
            useCache: false,
        })
    }
    sh.cd('..')
}
fs.unlinkSync(path.join(target, 'package.json'), '{}')
