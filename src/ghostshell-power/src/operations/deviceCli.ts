import type { BaseTerminalTabComponent } from 'ghostshell-terminal'
import { Subscription } from 'rxjs'
import { assertReviewed, freezeTargets, writeReviewed } from '../reviewTargets'

export const deviceCommands = {
    'IOS XE': { Interfaces: 'show ip interface brief', BGP: 'show ip bgp summary', HA: 'show redundancy states', Counters: 'show interfaces counters errors', Configuration: 'show running-config' },
    Junos: { Interfaces: 'show interfaces terse', BGP: 'show bgp summary', HA: 'show chassis cluster status', Counters: 'show interfaces extensive', Configuration: 'show configuration' },
}

export interface DevicePrompt { identity: string, mode: string, text: string }

export function parsePrompt (line: string): DevicePrompt | null {
    const match = /^([\w.-]+(?:@[\w.-]+)?)(\([\w./:-]+\))?([>#])\s*$/.exec(line.trim())
    if (!match) { return null }
    const junos = match[1].includes('@')
    return { identity: match[1], text: line.trim(), mode: match[2] || (junos ? (match[3] === '#' ? 'configuration' : 'operational') : (match[3] === '#' ? 'privileged' : 'user')) }
}

export function currentPrompt (terminal: BaseTerminalTabComponent<any>): DevicePrompt | null {
    const buffer = (terminal.frontend as any)?.xterm?.buffer.active
    return buffer ? parsePrompt(buffer.getLine(buffer.baseY + buffer.cursorY)?.translateToString(true) ?? '') : null
}

/** Runs only on a reviewed live CLI with a recognized prompt. A lost response never triggers a retry. */
export function bindDevice (terminal: BaseTerminalTabComponent<any>, beforeSend?: () => void) {
    const target = freezeTargets([terminal])[0]
    const firstPrompt = currentPrompt(terminal)
    if (!target.session?.open || !firstPrompt) { throw new Error(`${target.name} needs a connected terminal at an empty Cisco or Junos prompt`) }
    const session = terminal.session!
    let lastPrompt = firstPrompt
    const assertCurrent = () => {
        assertReviewed(target)
        if (currentPrompt(terminal)?.text !== lastPrompt.text) {
            throw new Error('CLI prompt or session changed. Review the target again.')
        }
    }
    return {
        id: terminal.profile?.inventory?.id || terminal.profile?.id || target.name,
        name: target.name + ' · ' + firstPrompt.text,
        get mode () { return lastPrompt.mode },
        initialMode: firstPrompt.mode,
        assertCurrent,
        command: async (command: string): Promise<string> => {
            if (/[^\x20-\x7e]/.test(command) || !command.trim()) { throw new Error('Enter one printable CLI command per line') }
            if (typeof terminal.write === 'function') { await terminal.write('') }
            assertCurrent()
            beforeSend?.()
            return new Promise((resolve, reject) => {
                let output = ''
                let complete = false
                const subs = new Subscription()
                const finish = (error?: Error, result = '') => {
                    if (complete) { return }
                    complete = true
                    clearTimeout(timer)
                    subs.unsubscribe()
                    if (error) { reject(error) } else { resolve(result) }
                }
                const timer = setTimeout(() => finish(new Error('Timed out waiting for the device prompt. Inspect the session before retrying.')), 30000)
                subs.add(session.closed$.subscribe(() => finish(new Error('Disconnected before the prompt returned'))))
                subs.add(session.output$.subscribe(chunk => {
                    output += chunk
                    if (output.length > 2 * 1024 * 1024) { finish(new Error('Output limit exceeded')); return }
                    const clean = output.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '').replace(/\r/g, '')
                    if (/(?:--More--|---\(more[^)]*\)---)\s*$/i.test(clean)) { finish(new Error('Pager active. Finish paging in the terminal and configure the device before retrying.')); return }
                    const lines = clean.split('\n')
                    const prompt = parsePrompt(lines[lines.length - 1])
                    if (!prompt || lines.length < 2) { return }
                    if (prompt.identity !== firstPrompt.identity) { finish(new Error('Unexpected device prompt')); return }
                    lastPrompt = prompt
                    lines.pop()
                    if (lines[0]?.trim() === command.trim()) { lines.shift() }
                    finish(undefined, lines.join('\n').trim())
                }))
                try { writeReviewed(target, command + '\r') } catch (err) { finish(err) }
            })
        },
    }
}

export function deviceRows (kind: string, output: string): string[] {
    const patterns: Record<string, RegExp> = {
        Interfaces: /^\s*(?:[A-Z][\w/-]*\d[\w./:-]*|(?:ge|xe|et|ae|irb|lo)-?[\d./:]+)\s+/i,
        BGP: /^\s*[0-9a-f:.]+\s+\d+\s+/i,
        HA: /(?:standby|active|primary|secondary|redundancy state|mastership)/i,
        Counters: /(?:errors?|drops?|discard|CRC)|^\s*[a-z-]+[\d./:-]+\s+\d+/i,
    }
    return output.split(/\r?\n/).filter(line => patterns[kind]?.test(line)).slice(0, 5000)
}
