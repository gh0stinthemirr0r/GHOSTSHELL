/**
 * GHOSTSHELL scripts (F-508): the header that declares a script, the transform that lets
 * scripts be written as modules, and permission checks. Pure module, unit-tested.
 *
 *   // @name Check interfaces
 *   // @description Lists interfaces that are down on every core switch
 *   // @permissions sessions, ui, fs:C:\reports
 *   // @param site "Site code" FRA
 *   // @schedule every 30m
 *
 *   import { gs } from 'ghostshell'
 *   export default async function run () { … }
 */
import * as path from 'path'

export type Permission = 'sessions' | 'tabs' | 'ui' | 'vault' | 'network' | `fs:${string}`

export interface ScriptParam {
    name: string
    prompt: string
    default: string
}

export interface ScriptManifest {
    name: string
    description: string
    permissions: Permission[]
    params: ScriptParam[]
    /** run every N ms while GHOSTSHELL is open (once enabled for the script) */
    everyMs: number|null
}

/** Always available: notifications, prompts, logging and sleep cannot reach anything */
export const DEFAULT_PERMISSIONS: Permission[] = ['ui']

const KNOWN = new Set(['sessions', 'tabs', 'ui', 'vault', 'network'])

export function parseDuration (text: string): number|null {
    const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)$/i.exec(text.trim())
    if (!m) {
        return null
    }
    const unit = { ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000 }[m[2].toLowerCase()]!
    const value = parseFloat(m[1]) * unit
    // never more often than every 10 seconds
    return value >= 10000 ? value : null
}

export function parseManifest (source: string, fallbackName: string): ScriptManifest {
    const manifest: ScriptManifest = { name: fallbackName, description: '', permissions: [...DEFAULT_PERMISSIONS], params: [], everyMs: null }
    for (const line of source.split(/\r?\n/).slice(0, 60)) {
        const m = /^\s*\/\/\s*@(\w+)\s*(.*)$/.exec(line)
        if (!m) {
            continue
        }
        const value = m[2].trim()
        switch (m[1].toLowerCase()) {
            case 'name':
                manifest.name = value || fallbackName
                break
            case 'description':
                manifest.description = value
                break
            case 'permissions':
                for (const item of value.split(',').map(x => x.trim()).filter(Boolean)) {
                    const lower = item.toLowerCase()
                    if (KNOWN.has(lower)) {
                        manifest.permissions.push(lower as Permission)
                    } else if (lower.startsWith('fs:') && item.length > 3) {
                        manifest.permissions.push(`fs:${item.slice(3).trim()}`)
                    }
                }
                break
            case 'param': {
                const p: (string|undefined)[]|null = /^([A-Za-z_]\w*)\s*(?:"([^"]*)")?\s*(.*)$/.exec(value)
                if (p) {
                    manifest.params.push({ name: p[1]!, prompt: p[2] ?? p[1]!, 'default': p[3]?.trim() ?? '' })
                }
                break
            }
            case 'schedule': {
                const every = /^every\s+(.+)$/i.exec(value)
                manifest.everyMs = every ? parseDuration(every[1]) : null
                break
            }
        }
    }
    manifest.permissions = [...new Set(manifest.permissions)]
    return manifest
}

/**
 * Script source → the body of an async function (gs, console, __exports). `import … from
 * 'ghostshell'` lines are dropped (gs is provided), `export default` becomes the entry point.
 */
export function transformScript (source: string): string {
    const body = source
        .replace(/^\s*import\s+(?:\{[^}]*\}|\*\s+as\s+\w+|\w+)\s+from\s+['"]ghostshell['"];?\s*$/gm, '')
        .replace(/^\s*export\s+default\s+/m, '__exports.default = ')
        .replace(/^\s*export\s+(async\s+function|function|const|let)\s/gm, '$1 ')
    return `${body}\n;if (typeof __exports.default === 'function') { return await __exports.default(gs) }`
}

function normalize (p: string): string {
    const resolved = path.resolve(p)
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved
}

/** Whether `target` lies inside a folder granted with fs:<folder> */
export function fsAllowed (permissions: Permission[], target: string): boolean {
    const t = normalize(target)
    return permissions
        .filter((p): p is `fs:${string}` => p.startsWith('fs:'))
        .map(p => normalize(p.slice(3)))
        .some(root => t === root || t.startsWith(root.endsWith(path.sep) ? root : root + path.sep))
}

export function hasPermission (permissions: Permission[], needed: Permission): boolean {
    return permissions.includes(needed)
}

/** A regular expression that matches `text` literally at the end of the output */
export function promptPattern (text: string): { source: string, flags: string } {
    return { source: text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+$/, '') + '\\s*$', flags: '' }
}
