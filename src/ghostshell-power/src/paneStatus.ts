import { parsePrompt } from './operations/deviceCli'

const clean = (value: unknown) => typeof value === 'string' ?
    value.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '').trim().slice(0, 100) : ''

export interface PaneState {
    profile: any
    route?: any
    open: boolean
    line: string
    recording: boolean
    observing: boolean
    targets: number
    vault: 'locked' | 'open' | 'off'
    recall: string
}

/** Only the explicitly labelled inference is derived from terminal output. */
export function paneStatus (s: PaneState) {
    const p = s.profile ?? {}
    const inventory = p.inventory ?? {}
    const options = p.options ?? {}
    const ssh = p.type === 'ssh'
    const route = ssh && s.open ? s.route : null
    const env = clean(p.environment) || clean(inventory.environment)
    const identity = [clean(route?.account) || clean(options.user), clean(route?.host) || clean(options.host)].filter(Boolean).join('@')
    const target = [clean(inventory.tenant), clean(inventory.site), clean(inventory.vrf), identity || clean(p.name) || 'Local'].filter(Boolean).join(' / ')
    const inferred = s.open && ['ssh', 'telnet', 'serial'].includes(p.type) ? parsePrompt(s.line.slice(0, 300))?.mode : null
    const risk = /^(production|prod)$/i.test(env) || s.targets > 1 || s.recording || s.observing || p.type === 'telnet'
    const kex = ({ hybrid: 'Hybrid', pq: 'PQ', mixed: 'Mixed', classical: 'Classical' } as any)[route?.state] || 'Unknown'
    const status = [
        s.targets > 1 && 'DRAFT ×' + s.targets, s.recording && 'REC', s.observing && 'OBSERVER',
        env && env.toUpperCase(), !s.open && 'OFFLINE',
        ssh && s.open && ('KEX ' + kex + (route?.hops > 1 ? ' ×' + route.hops : '') + (route?.verified ? '' : ' · trust unconfirmed')),
        p.type === 'telnet' && 'TELNET · cleartext', 'Vault ' + s.vault, s.recall,
        inferred && 'Mode inferred ' + inferred,
    ].filter(Boolean).join('  ·  ')
    const details = [target, status, clean(route?.label), clean(route?.fingerprint), clean(route?.observedAt)].filter(Boolean).join('\n')
    return { target, status, risk, details }
}
