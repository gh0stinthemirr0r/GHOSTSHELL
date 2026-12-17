/**
 * GhostLine aliases (F-410), using doskey macro syntax:
 *   $1-$9 arguments   $* all arguments   $T command separator
 *   $G >   $L <   $B |   $$ $
 * In Overlay Mode they are expanded by GhostLine before the line reaches cmd.exe, so
 * they work without doskey and show the expanded command in the scrollback.
 */

/** Split arguments the way doskey does: whitespace-separated, double quotes group */
function splitArgs (text: string): string[] {
    const args: string[] = []
    const re = /"[^"]*"?|[^\s"]+(?:"[^"]*"?[^\s"]*)*/g
    let m: RegExpExecArray | null = null
    while ((m = re.exec(text)) !== null) {
        args.push(m[0])
    }
    return args
}

export function expandMacro (template: string, argText: string): string {
    const args = splitArgs(argText)
    return template.replace(/\$([1-9*TtGgLlBb$])/g, (_, code: string) => {
        switch (code) {
            case '*': return argText.trim()
            case 'T': case 't': return ' & '
            case 'G': case 'g': return '>'
            case 'L': case 'l': return '<'
            case 'B': case 'b': return '|'
            case '$': return '$'
            default: return args[parseInt(code) - 1] ?? ''
        }
    }).trim()
}

export function findAlias (aliases: Record<string, string>, name: string): string | null {
    const lower = name.toLowerCase()
    for (const [key, value] of Object.entries(aliases)) {
        if (key.toLowerCase() === lower) {
            return value
        }
    }
    return null
}

/**
 * Expand an alias in command position of the first command of the line. Returns the
 * line unchanged when the first word is not an alias. A leading space or `^` before the
 * word bypasses expansion (like doskey's leading-space rule).
 */
export function expandAliases (line: string, aliases: Record<string, string>): string {
    if (!line || /^[\s^]/.test(line)) {
        return line
    }
    const m = /^([^\s&|<>()"^]+)(\s.*)?$/s.exec(line)
    if (!m) {
        return line
    }
    const template = findAlias(aliases, m[1])
    if (template === null) {
        return line
    }
    return expandMacro(template, (m[2] as string | undefined) ?? '')
}

/** Validate an alias name: no spaces or cmd metacharacters */
export function isValidAliasName (name: string): boolean {
    return /^[^\s&|<>()"^%!=]+$/.test(name)
}
