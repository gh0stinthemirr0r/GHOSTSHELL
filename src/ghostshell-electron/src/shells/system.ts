import * as fs from 'fs'
import * as path from 'path'
import { ShellSystem } from './discovery'

/* eslint-disable block-scoped-var */
try {
    var wnr = require('windows-native-registry') // eslint-disable-line @typescript-eslint/no-var-requires, no-var
} catch { }

/**
 * Windows App Execution Aliases (WindowsApps\…\pwsh.exe) can fail stat even though they run;
 * listing the parent folder finds them without resolving the reparse point.
 */
function exists (file: string): boolean {
    try {
        fs.statSync(file)
        return true
    } catch { }
    try {
        const name = path.basename(file).toLowerCase()
        return fs.readdirSync(path.dirname(file)).some(n => n.toLowerCase() === name)
    } catch {
        return false
    }
}

const hiveOf = (hive: 'HKCU' | 'HKLM') => hive === 'HKLM' ? wnr?.HK.LM : wnr?.HK.CU

/** The real machine, for shell discovery */
export const windowsSystem: ShellSystem = {
    env: process.env,
    exists,
    readdir: dir => {
        try {
            return fs.readdirSync(dir)
        } catch {
            return []
        }
    },
    readFile: file => {
        try {
            return fs.readFileSync(file, 'utf-8')
        } catch {
            return null
        }
    },
    subkeys: (hive, key) => {
        try {
            return wnr?.listRegistrySubkeys(hiveOf(hive), key) ?? []
        } catch {
            return []
        }
    },
    values: (hive, key) => {
        try {
            const k = wnr?.getRegistryKey(hiveOf(hive), key)
            return k ? Object.fromEntries(Object.entries(k).map(([name, v]: [string, any]) => [name, v?.value])) : null
        } catch {
            return null
        }
    },
}

/** Discovery results are reused for a few seconds: profile lists are built often */
export function cached<T> (compute: () => T, ttlMs = 10000): () => T {
    let at = 0
    let value: T|null = null
    return () => {
        if (value === null || Date.now() - at > ttlMs) {
            value = compute()
            at = Date.now()
        }
        return value
    }
}
