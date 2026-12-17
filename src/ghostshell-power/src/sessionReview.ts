/** Only explicit, non-secret fields belong in the display or event history. */
export type AccessAction = 'End session'|'Revoke observer'|'Stop recording'|'Stop listener'|'Link incident'|'Unlink incident'
type Result = 'Cancelled'|'Changed'|'Failed'|'Completed'
export type Observer = { actor: string|null, version: number|null, seconds: number }
type HistoryEntry = { time: string, id: number, action: AccessAction, result: Result }

export class SessionAccessLedger {
    private next = 0
    private ids = new WeakMap<object, number>()
    private links = new WeakMap<object, string>()
    readonly events: HistoryEntry[] = []

    id (session: object): number {
        if (!this.ids.has(session)) { this.ids.set(session, ++this.next) }
        return this.ids.get(session)!
    }

    ticket (session: object): string { return this.links.get(session) ?? '' }

    link (session: object, ticket: string): void {
        if (ticket && !/^[a-zA-Z0-9][a-zA-Z0-9./_-]{0,63}$/.test(ticket)) { throw new Error('Invalid incident ID') }
        if (ticket) { this.links.set(session, ticket) } else { this.links.delete(session) }
        this.record(this.id(session), ticket ? 'Link incident' : 'Unlink incident', 'Completed')
    }

    clearLinks (): void { this.links = new WeakMap() }

    record (id: number, action: AccessAction, result: Result): Result {
        this.events.unshift({ time: new Date().toISOString(), id, action, result })
        this.events.splice(100)
        return result
    }

    async run (id: number, action: AccessAction, valid: () => boolean, confirm: () => Promise<boolean>, perform: () => Promise<void>): Promise<Result> {
        try {
            if (!valid()) { return this.record(id, action, 'Changed') }
            if (!await confirm()) { return this.record(id, action, 'Cancelled') }
            if (!valid()) { return this.record(id, action, 'Changed') }
            await perform()
            return this.record(id, action, 'Completed')
        } catch {
            return this.record(id, action, 'Failed')
        }
    }
}

export function label (value: unknown): string {
    if (typeof value !== 'string') { return '' }
    return value.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').trim().slice(0, 120)
}

function expiry (value: unknown): string {
    if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) { return 'unknown' }
    return new Date(value).toISOString() + (Date.parse(value) <= Date.now() ? ' (expired)' : '')
}

function listenerName (port: any): string {
    const name = label(port.type) + ' · ' + label(port.host) + ':' + Number(port.port)
    return port.type === 'Dynamic' ? name : name + ' → ' + label(port.targetAddress) + ':' + Number(port.targetPort)
}

export function reviewHop (hop: any, index: number) {
    const access = hop.accessSummary
    const name = (index ? 'Jump ' + index : 'Destination') + ' · ' + label(hop.profile?.options?.host)
    const listeners = (hop.forwardedPorts ?? []).map((port: any) => {
        const title = listenerName(port)
        // A jump server or shared connection may serve terminals outside this pane.
        const valid = () => !index && hop.open && hop.accessSummary?.references === 1 &&
            hop.forwardedPorts.includes(port) && title === listenerName(port)
        return { title, enabled: valid(), valid, stop: () => hop.removePortForward(port) }
    })
    return {
        name, listeners, online: !!hop.open,
        forwarding: access ? [
            access.references > 1 ? 'Shared transport' : 'Transport references ' + access.references,
            'Agent grants ' + access.agent, 'X11 grants ' + access.x11, 'Forwarded channels ' + access.channels,
        ].join(' · ') : 'Forwarding state unknown',
        expiries: 'User certificate ' + expiry(access?.credentialExpires) + ' · Initial grant ' + expiry(access?.grantExpires) +
            ' · Host certificate ' + expiry(hop.security?.certificateExpiry),
    }
}

export function reviewPane (tools: any, ledger: SessionAccessLedger) {
    const pane = tools.terminal
    const session = pane.session
    const profile = pane.profile
    const type = label(profile?.type)
    const inventory = profile?.inventory
    const title = label(profile?.name) || 'Unnamed profile'
    const scope = [type, label(inventory?.tenant), label(inventory?.site), label(inventory?.vrf),
        label(inventory?.environment)].filter(Boolean).join(' · ')
    const hops = [...(pane.connectionChain ?? [])]
    const pty = type === 'local' ? session?.getID?.() : null
    const channel = session?.shell
    const epoch = pane.inputEpoch
    const logger = tools.logger
    const generation = logger?.generation
    const id = ledger.id(session ?? pane)
    const valid = () => !!session && pane.session === session && pane.profile === profile &&
        epoch === pane.inputEpoch && session.shell === channel &&
        (type !== 'local' || pty === session.getID?.()) &&
        hops.length === (pane.connectionChain ?? []).length && hops.every((h, i) => pane.connectionChain[i] === h)
    const open = !!session?.open
    const canEnd = open && (type === 'local' && !!pty || type === 'ssh' && !!channel && !!pane.endReviewedShell ||
        ['serial', 'telnet'].includes(type) && !!pane.disconnect)
    return {
        id, type, title, scope, tools, session, pty, open, canEnd, valid,
        hops: hops.map(reviewHop), observer: null as Observer|null,
        recording: tools.logging ? logger.encrypted ? 'Encrypted' : 'Plaintext' : 'Off',
        recordingValid: () => tools.logging && logger === tools.logger && generation === logger.generation,
        async end (): Promise<void> {
            if (!canEnd || !valid() || !session.open) { throw new Error('Session changed') }
            if (type === 'ssh') { await pane.endReviewedShell(session) }
            else if (type === 'local') { await session.destroy() }
            else { await pane.disconnect() }
        },
    }
}

export type SessionRow = ReturnType<typeof reviewPane>
