#!/usr/bin/env node
/* eslint-disable @typescript-eslint/prefer-nullish-coalescing */
import { build as builder } from 'electron-builder'
import * as vars from './vars.mjs'
import { writeBuiltinHashes } from './builtin-integrity.mjs'

const isTag = (process.env.GITHUB_REF || '').startsWith('refs/tags/')

process.env.ARCH = (process.env.ARCH || process.arch) === 'arm' ? 'armv7l' : process.env.ARCH || process.arch

writeBuiltinHashes(vars.builtinPlugins, vars.version)

builder({
    dir: true,
    linux: ['deb', 'tar.gz', 'rpm', 'pacman', 'appimage'],
    armv7l: process.env.ARCH === 'armv7l',
    arm64: process.env.ARCH === 'arm64',
    config: {
        npmRebuild: false,
        extraMetadata: {
            version: vars.version,
        },
        // GHOSTSHELL update feed (F-904): generic HTTPS provider when GHOSTSHELL_UPDATE_URL is set
        // null (not undefined): no feed configured means no app-update.yml, rather than one
        // guessed from a repository field
        publish: vars.updateFeedConfig ? [vars.updateFeedConfig] : null,
    },
    publish: (vars.updateFeedConfig && isTag && process.env.GHOSTSHELL_PUBLISH) ? 'always' : 'never',
}).catch(e => {
    console.error(e)
    process.exit(1)
})
