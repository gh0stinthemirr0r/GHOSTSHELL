/**
 * Paste safety (F-516): spot pasted text that would do something drastic or that
 * hides what it really contains, so the user gets a chance to look first.
 */

interface Rule {
    reason: string
    test: RegExp
}

const RULES: Rule[] = [
    { reason: 'reboots a network device', test: /^\s*(?:reload(?:\s|$)|request system (?:reboot|power-off)(?:\s|$))/im },
    { reason: 'erases device configuration', test: /^\s*(?:write erase|erase (?:startup-config|nvram:)|request system zeroize)(?:\s|$)/im },
    { reason: 'disables an interface or device service', test: /^\s*(?:shutdown|(?:set|deactivate) interfaces \S+ (?:.*\s)?disable)\s*$/im },
    { reason: 'recursively deletes from the filesystem root or home directory', test: /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)\s+(\/|~|\/\*|\*|\$HOME)(\s|$)/i },
    { reason: 'pipes a downloaded script straight into a shell', test: /\b(curl|wget|fetch)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/i },
    { reason: 'runs a downloaded script with Invoke-Expression', test: /\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n]*\|\s*(iex|invoke-expression)\b|\b(iex|invoke-expression)\s*\(?\s*\(?\s*(new-object\s+net\.webclient|iwr|irm|invoke-webrequest|invoke-restmethod)/i },
    { reason: 'contains a fork bomb', test: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/ },
    { reason: 'formats or overwrites a disk', test: /\bmkfs(\.\w+)?\s+\/dev\/|\bdd\b[^\n]*\bof=\/dev\/(sd|nvme|hd|disk|mmcblk)|>\s*\/dev\/(sd[a-z]|nvme\d)|\bformat\s+[a-z]:(\s|$)|\bdiskpart\b/i },
    { reason: 'deletes a whole drive (cmd)', test: /\b(del|erase)\b[^\n]*\/s\b[^\n]*\b[a-z]:\\(\*|\s|$)|\b(rd|rmdir)\b[^\n]*\/s\b[^\n]*\b[a-z]:\\?(\s|$)/i },
    { reason: 'force-deletes a drive root (PowerShell)', test: /\bremove-item\b[^\n]*\s[a-z]:\\?\*?(\s|$)[^\n]*-recurse|\bremove-item\b[^\n]*-recurse[^\n]*\s[a-z]:\\?\*?(\s|$)/i },
    { reason: 'makes the whole filesystem world-writable', test: /\bchmod\s+-R\s+0?777\s+\/(\s|$)/ },
]

/** Bidirectional overrides and zero-width characters that hide what text really says */
const INVISIBLE = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]/
/** ESC / C1 control sequences smuggled into clipboard contents (pastejacking) */
const CONTROL_SEQUENCE = /[\x1b\x9b]/

/** Returns why the text deserves a second look, or null when it looks ordinary */
export function findPasteHazard (text: string): string | null {
    if (CONTROL_SEQUENCE.test(text)) {
        return 'contains terminal control sequences that could run commands or hide text'
    }
    if (INVISIBLE.test(text)) {
        return 'contains invisible or text-direction control characters'
    }
    for (const rule of RULES) {
        if (rule.test.test(text)) {
            return rule.reason
        }
    }
    return null
}
