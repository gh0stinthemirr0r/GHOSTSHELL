import { interactivePowerShell, keyPlan, writeIntegrationFiles } from '../engine/nativeKeys'
import { enabledSegments } from '../engine/promptSegments'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { ConfigService, LogService, Logger, PlatformService } from 'ghostshell-core'
import { LocalShellIntegration, LocalShellLaunch } from 'ghostshell-local'
import { buildPowerShellScript } from './script'
import { isPowerShell, withPowerShellIntegration } from './launch'

/**
 * GhostShell's integration for PowerShell tabs (F-411): prompt marks and the current folder, the
 * NEON GRID prompt and Tab completion from GhostLine's grammars. Writes ghostshell.ps1 next to the
 * config file and loads it after the user's profile; Settings → GhostLine → PowerShell.
 * @hidden
 */
@Injectable()
export class PowerShellIntegration extends LocalShellIntegration {
    private logger: Logger

    constructor (
        private config: ConfigService,
        private platform: PlatformService,
        log: LogService,
    ) {
        super()
        this.logger = log.create('ghostline:powershell')
    }

    async prepare (launch: LocalShellLaunch): Promise<Pick<LocalShellLaunch, 'args' | 'env'>> {
        const settings = this.config.store.ghostline?.powershell
        const prompt = this.config.store.ghostline?.prompt ?? {}
        if (launch.promptMode === 'native' || launch.promptMode === 'starship') {
            if (launch.shellType === 'cmd' && launch.env.GHOSTLINE === '1') {
                const env = { ...launch.env }
                delete env.PROMPT
                delete env.GHOSTLINE
                return { args: launch.args, env }
            }
            return launch
        }
        const ghostline = this.config.store.ghostline
        const native = {
            keys: ghostline?.nativeKeys === true, marks: ghostline?.nativeMarks === true,
            sessionHistory: ghostline?.nativeSessionHistory === true, keepSearch: ghostline?.preserveSearch !== false,
        }
        if (native.keys || native.marks || native.sessionHistory) {
            const configPath = this.platform.getConfigPath()
            if (configPath) {
                const plan = keyPlan(launch, '', native)
                if (plan) {
                    if (!Object.keys(plan.files).length) { return { args: plan.args, env: plan.env } }
                    const dir = await writeIntegrationFiles(configPath, plan.files)
                    const ready = dir && keyPlan(launch, dir.replace(/\\/g, '/'), native)
                    if (!ready) { this.logger.warn('Shell integration unavailable. Check the startup directory.'); return launch }
                    return { args: ready.args, env: ready.env }
                }
            }
        }
        const style = ['sunset', 'ronin', 'palm', 'mono', 'ascii'].includes(prompt.style) ? prompt.style : 'sunset'
        const one = prompt.layout === 'one'
        const flat = prompt.separator === 'flat'
        if (launch.shellType === 'cmd' && launch.env.GHOSTLINE === '1' && launch.env.PROMPT?.includes('133;B;ghostline')) {
            const fg = style === 'palm' ? '38;2;177;255;222' : style === 'mono' ? '97' : '96'
            const bg = style === 'ronin' ? '103' : style === 'palm' ? '105' : style === 'mono' ? '107' : '106'
            const join = prompt.separator === 'minimal' ? ' ' : flat ? ' | ' : ' ▶ '
            const shell = style === 'ascii' ? 'CMD' : '$E[30;' + bg + 'm CMD $E[0m'
            const directory = style === 'ascii' ? '$P' : '$E[' + fg + 'm$P$E[0m'
            const promptText = enabledSegments(prompt).filter(k => ['shell','path'].includes(k)).map(k => k === 'shell' ? shell : directory).join(join)
            const caret = style === 'ascii' ? '$G ' : '$E[1;' + (style === 'ronin' ? '93' : style === 'mono' ? '97' : '95') + 'm❯$E[0m '
            const start = launch.env.PROMPT.indexOf('$E[', 1)
            const end = launch.env.PROMPT.lastIndexOf('$E]133;B;ghostline')
            if (start >= 0 && end > start) {
                const PROMPT = launch.env.PROMPT.slice(0, start) + promptText + (one ? ' ' : '$_') + caret + launch.env.PROMPT.slice(end)
                return { args: launch.args, env: { ...launch.env, PROMPT } }
            }
        }
        if (settings?.enabled !== true || !isPowerShell(launch.command) || !interactivePowerShell(launch.args)) {
            return launch
        }
        const script = await this.writeScript()
        if (!script) {
            return launch
        }

        const args = withPowerShellIntegration(launch.args, script, {
            prompt: launch.promptMode === 'builtin' || settings.prompt !== false,
            completions: settings.completions !== false,
            git: prompt.gitStatus !== false,
            slowMs: prompt.duration === false ? 0 : Number.isSafeInteger(prompt.durationThresholdMs) ?
                Math.min(86400000, Math.max(0, prompt.durationThresholdMs)) : 2000,
        })
        return args ? { args, env: { ...launch.env, GHOSTLINE_PALETTE: style, GHOSTLINE_LAYOUT: one ? 'one' : 'two',
            GHOSTLINE_SEGMENTS: enabledSegments(prompt).join(','),
            GHOSTLINE_SEPARATOR: prompt.separator === 'minimal' ? 'minimal' : flat ? 'flat' : 'angled',
            GHOSTLINE_KEYS: settings.historyKeys === true ? '1' : '0',
            GHOSTLINE_KEEP_SEARCH: native.keepSearch ? '1' : '0',
            GHOSTLINE_SESSION_ONLY: native.sessionHistory ? '1' : '0',
            GHOSTLINE_REPORT_CWD: settings.reportDirectory === false ? '0' : '1' } } : launch
    }

    /** UTF-8 with a byte order mark, which Windows PowerShell 5.1 needs; rewritten only when it changed */
    private async writeScript (): Promise<string|null> {
        const configPath = this.platform.getConfigPath()
        if (!configPath) {
            return null
        }
        const template = require('./ghostshell.ps1')
        const content = '﻿' + buildPowerShellScript(typeof template === 'string' ? template : template.default)
        const dir = await writeIntegrationFiles(configPath, { 'ghostshell.ps1': content })
        if (!dir) { this.logger.warn('PowerShell integration unavailable. Check the startup directory.'); return null }
        return path.join(dir, 'ghostshell.ps1')
    }
}
