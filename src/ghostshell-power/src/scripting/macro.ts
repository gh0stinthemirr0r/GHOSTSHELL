/**
 * Macros (F-509): recorded keystrokes with timing, and their conversion into a script with
 * waitFor steps inferred from the prompts seen while recording. Text typed at a password
 * prompt is never recorded: it becomes a step that asks at playback. Pure, unit-tested.
 */

export interface MacroStep {
    /** keystrokes to send */
    data?: string
    /** instead of data: ask for a secret at playback (the prompt it answered) */
    secret?: string
    /** pause before this step */
    delayMs: number
}

export interface Macro {
    name: string
    steps: MacroStep[]
}

/** One entered line, with the prompt it answered */
export interface RecordedLine {
    prompt: string
    line: string|null
    secret: boolean
}

// ends with a colon or question mark: "Password:", "[sudo] password for x:", "Enter passphrase for key …:"
const PASSWORD_PROMPT = /(pass(word|phrase|code)?|\bpin|secret|token|verification code)[^:\n]{0,60}[:?]\s*$/i

export function isPasswordPrompt (line: string): boolean {
    return PASSWORD_PROMPT.test(line)
}

/** Last non-empty line of terminal output */
export function lastLine (text: string): string {
    return text.replace(/\r/g, '').split('\n').filter(l => l.trim()).pop() ?? ''
}

/** Keystrokes typed quickly in a row become one step (the macro stays short, timing where it matters) */
export function compressSteps (steps: MacroStep[], joinBelowMs = 300): MacroStep[] {
    const out: MacroStep[] = []
    for (const step of steps) {
        const prev = out.length ? out[out.length - 1] : undefined
        if (prev?.data !== undefined && step.data !== undefined && step.delayMs < joinBelowMs && !prev.data.endsWith('\r')) {
            prev.data += step.data
        } else {
            out.push({ ...step })
        }
    }
    return out
}

export function scaleDelays (steps: MacroStep[], factor: number): MacroStep[] {
    return steps.map(s => ({ ...s, delayMs: Math.round(s.delayMs * factor) }))
}

function escapeRegExp (text: string): string {
    return text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
}

/**
 * The stable end of a prompt: its last word, or only its last character when that word
 * carries a path or counter that changes ("user@host:~/src$" → "$")
 */
export function promptSuffix (prompt: string): string {
    const trimmed = prompt.replace(/\s+$/, '')
    const word = trimmed.split(/\s+/).pop() ?? ''
    if (!word) {
        return ''
    }
    if (word.length > 12 || /[\\/~\d]/.test(word.slice(0, -1))) {
        return word.slice(-1)
    }
    return word
}

/** A script (F-508) that replays the recorded lines, waiting for each prompt first */
export function macroToScript (name: string, lines: RecordedLine[], recorded = new Date()): string {
    const body: string[] = []
    let secrets = 0
    for (const l of lines) {
        const suffix = promptSuffix(l.prompt)
        if (suffix) {
            body.push(`    await s.waitFor(/${escapeRegExp(suffix)}\\s*$/, { timeoutMs: 30000 })`)
        }
        if (l.secret) {
            secrets++
            const variable = `secret${secrets}`
            body.push(`    const ${variable} = await gs.ui.prompt(${JSON.stringify(l.prompt.trim() || 'Password')}, '', { secret: true })`)
            body.push(`    if (${variable} === null) {`)
            body.push(`        return 'Cancelled'`)
            body.push('    }')
            body.push(`    await s.sendLine(${variable})`)
        } else {
            body.push(`    await s.sendLine(${JSON.stringify(l.line ?? '')})`)
        }
    }
    return [
        `// @name ${name}`,
        `// @description Recorded ${recorded.toISOString().slice(0, 16).replace('T', ' ')}`,
        '// @permissions sessions',
        '',
        'export default async function run () {',
        '    const s = await gs.sessions.active()',
        '    if (!s) {',
        `        throw new Error('Focus the terminal to run this in')`,
        '    }',
        ...body,
        '}',
        '',
    ].join('\n')
}
