/**
 * GhostLine prompt for cmd.exe (F-408 / F-409).
 *
 * cmd.exe has no native shell integration, so GhostLine sets PROMPT to emit
 *   OSC 133;D  - previous command finished      OSC 133;A - prompt start
 *   OSC 9;9    - current working directory      OSC 2     - tab title (the path)
 *   OSC 133;B;ghostline - command input start (GhostLine Overlay engages here)
 * around a NEON GRID two-line prompt. GHOSTSHELL's OSC processor turns these into
 * command marks, cwd tracking and event-reactive effects.
 *
 * cmd PROMPT codes: $E = ESC, $P = drive+path, $_ = newline.
 */

const OSC = (body: string): string => `$E]${body}$E\\`
const SGR = (params: string): string => `$E[${params}m`
const RESET = SGR('0')

/** SGR parameters for each prompt part */
export interface GhostLinePromptStyle {
    frame: string
    path: string
    caret: string
}

/**
 * ANSI palette slots rather than fixed RGB, so the prompt re-themes live with the active
 * NEON GRID pack (and any custom color scheme): magenta frame, bold cyan path,
 * bright magenta caret.
 */
export const NEON_PROMPT: GhostLinePromptStyle = {
    frame: '35',
    path: '1;36',
    caret: '1;95',
}

export function buildGhostLinePrompt (style: GhostLinePromptStyle = NEON_PROMPT): string {
    return [
        OSC('133;D'),
        OSC('133;A'),
        OSC('9;9;$P'),
        OSC('2;$P'),
        SGR(style.frame), '╭─ ', SGR(style.path), '$P', RESET,
        '$_',
        SGR(style.frame), '╰─', SGR(style.caret), '❯', RESET, ' ',
        // the `ghostline` tag tells GhostLine Overlay this input position belongs to a
        // cmd.exe it can drive (not e.g. a nested PowerShell with its own OSC 133)
        OSC('133;B;ghostline'),
    ].join('')
}
