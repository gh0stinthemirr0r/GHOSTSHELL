import { GRAMMARS, Grammar, KUBE_RESOURCES } from '../engine/grammars'
import { quotePowerShell } from './launch'

/**
 * A grammar node as the PowerShell completer in ghostshell.ps1 reads it. Subcommands and flags
 * are [name, value] pairs rather than objects: PowerShell's JSON objects ignore case, which
 * would merge flags such as -b and -B.
 */
export interface CompactGrammar {
    /** description */
    d?: string
    /** argument generator */
    a?: string
    /** subcommands */
    s?: [string, CompactGrammar][]
    /** flags */
    f?: [string, string][]
}

export function compactGrammar (grammar: Grammar): CompactGrammar {
    const node: CompactGrammar = {}
    if (grammar.description) {
        node.d = grammar.description
    }
    if (grammar.args) {
        node.a = grammar.args
    }
    if (grammar.subcommands) {
        node.s = Object.entries(grammar.subcommands).map(([name, sub]) => [name, compactGrammar(typeof sub === 'string' ? { description: sub } : sub)])
    }
    if (grammar.flags) {
        node.f = Object.entries(grammar.flags)
    }
    return node
}

/** The completer's data: every command's grammar, and the Kubernetes resource names */
export function completionData (grammars: Record<string, Grammar> = GRAMMARS): string {
    return JSON.stringify({
        c: Object.entries(grammars).map(([name, grammar]) => [name, compactGrammar(grammar)]),
        k: KUBE_RESOURCES,
    })
}

/** The integration script: the ghostshell.ps1 template with GhostLine's grammars filled in */
export function buildPowerShellScript (template: string, grammars: Record<string, Grammar> = GRAMMARS): string {
    // one line of JSON, so it cannot end the single-quoted here-string that holds it
    const data = completionData(grammars)
    const commands = Object.keys(grammars).map(quotePowerShell).join(', ')
    // replacer functions: the JSON may contain $ patterns that a replacement string would expand
    return template
        .replace('__GHOSTSHELL_COMPLETION_DATA__', () => data)
        .replace('__GHOSTSHELL_COMMANDS__', () => commands)
}
