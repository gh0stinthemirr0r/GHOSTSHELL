#!/usr/bin/env node
/* eslint-disable @typescript-eslint/prefer-nullish-coalescing */
import { build as builder } from 'electron-builder'
import * as vars from './vars.mjs'
import { writeBuiltinHashes } from './builtin-integrity.mjs'

const isTag = (process.env.GITHUB_REF || '').startsWith('refs/tags/')

process.env.ARCH = process.env.ARCH || process.arch

if (process.env.GITHUB_HEAD_REF) {
    delete process.env.CSC_LINK
    delete process.env.CSC_KEY_PASSWORD
    process.env.CSC_IDENTITY_AUTO_DISCOVERY = 'false'
}

process.env.APPLE_ID ??= process.env.APPSTORE_USERNAME
process.env.APPLE_APP_SPECIFIC_PASSWORD ??= process.env.APPSTORE_PASSWORD

writeBuiltinHashes(vars.builtinPlugins, vars.version)

builder({
    dir: true,
    mac: ['dmg', 'zip'],
    x64: process.env.ARCH === 'x86_64',
    arm64: process.env.ARCH === 'arm64',
    config: {
        extraMetadata: {
            version: vars.version,
            teamId: process.env.APPLE_TEAM_ID,
        },
        forceCodeSigning: !!process.env.CSC_LINK,
        mac: {
            identity: !process.env.CI || process.env.CSC_LINK ? undefined : null,
            notarize: !!process.env.APPLE_TEAM_ID,
        },
        npmRebuild: process.env.ARCH !== 'arm64',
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
