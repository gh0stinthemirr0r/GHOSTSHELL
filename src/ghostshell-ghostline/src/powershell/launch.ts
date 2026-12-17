/**
 * Loading GhostShell's PowerShell integration (F-411) into a PowerShell tab: which shells get it,
 * and the command line that dot-sources ghostshell.ps1 after the user's profile. Pure, unit-tested.
 */

export interface PowerShellIntegrationOptions {
    /** the NEON GRID prompt (only when the user has no prompt of their own) */
    prompt: boolean
    /** Tab completion from GhostLine's grammars */
    completions: boolean
    /** the git branch in the prompt */
    git: boolean
    /** show how long a command took when it ran at least this long; 0 = never */
    slowMs: number
}

/** PowerShell 7 (pwsh) and Windows PowerShell, by file name */
export function isPowerShell (command: string): boolean {
    const name = command.trim().replace(/^"|"$/g, '').split(/[\\/]/).pop()?.toLowerCase() ?? ''
    return ['pwsh', 'pwsh.exe', 'powershell', 'powershell.exe'].includes(name)
}

/** A PowerShell single-quoted string; PowerShell also takes the typographic quotes as quotes */
export function quotePowerShell (text: string): string {
    return `'${text.replace(/['‘’‚‛]/g, '$&$&')}'`
}

/** The command that loads the integration; a failure (e.g. a blocking execution policy) is silent */
export function bootstrapCommand (scriptPath: string, options: PowerShellIntegrationOptions): string {
    const params = [
        options.prompt ? ' -Prompt' : '',
        options.completions ? ' -Completions' : '',
        options.git ? ' -Git' : '',
        options.slowMs > 0 ? ` -SlowMs ${Math.round(options.slowMs)}` : '',
    ].join('')
    return `try { . ${quotePowerShell(scriptPath)}${params} } catch { }`
}

// PowerShell takes any unambiguous prefix of a parameter name, with - or /
/** a script, an encoded command, a non-interactive session, or just the version or help */
const NOT_INTERACTIVE = /^[-/](f|fi|fil|file|e|ec|en|enc\w*|noni\w*|v|ver\w*|h|help|\?)$/i
const COMMAND = /^[-/](c|co|com|comm|comma|comman|command)$/i
const NO_EXIT = /^[-/]noe\w*$/i

/**
 * The arguments that start an interactive PowerShell with the integration loaded, or null when
 * the arguments do not start an interactive shell (a script, a one-off -Command, -NonInteractive).
 */
export function withPowerShellIntegration (args: string[], scriptPath: string, options: PowerShellIntegrationOptions): string[] | null {
    if (args.some(arg => NOT_INTERACTIVE.test(arg))) {
        return null
    }
    const bootstrap = bootstrapCommand(scriptPath, options)
    const commandIndex = args.findIndex(arg => COMMAND.test(arg))
    if (commandIndex === -1) {
        return [...args, '-NoExit', '-Command', bootstrap]
    }
    // -Command takes the rest of the line, and keeps the shell open only with -NoExit before it
    if (!args.slice(0, commandIndex).some(arg => NO_EXIT.test(arg))) {
        return null
    }
    const command = args.slice(commandIndex + 1).join(' ').trim()
    if (command === '-') {
        // commands from standard input
        return null
    }
    return [...args.slice(0, commandIndex + 1), command ? `${command}; ${bootstrap}` : bootstrap]
}
