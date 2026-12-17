#!/usr/bin/env node
import * as vars from './vars.mjs'
import log from 'npmlog'
import webpack from 'webpack'
import { promisify } from 'node:util'

// `node scripts/build-modules.mjs ghostshell-terminal ghostshell-fx` rebuilds only those
// packages ("app" = main + renderer entry); no arguments builds everything.
const only = process.argv.slice(2)
const configs = only.length
    ? only.flatMap(x => x === 'app'
        ? ['../app/webpack.config.main.mjs', '../app/webpack.config.mjs']
        : x === 'diagnose' ? ['./diagnose/webpack.config.mjs'] : [`../${x}/webpack.config.mjs`])
    : [
        '../app/webpack.config.main.mjs',
        '../app/webpack.config.mjs',
        ...vars.allPackages.map(x => `../${x}/webpack.config.mjs`),
        './diagnose/webpack.config.mjs',
    ];

(async () => {
    try {
        for (const c of configs) {
            log.info('build', c)
            const stats = await promisify(webpack)((await import(c)).default())
            console.log(stats.toString({ colors: true }))
            if (stats.hasErrors()) {
                process.exit(1)
            }
        }
    } catch (error) {
        log.error('build', String(error))
        process.exit(1)
    }
})()
