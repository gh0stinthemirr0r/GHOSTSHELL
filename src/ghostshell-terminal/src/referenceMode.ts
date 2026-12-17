import type { connectionResource } from 'ghostshell-core'
import type { BaseTerminalTabComponent } from './api/baseTerminalTab.component'

type Pane = BaseTerminalTabComponent<any>
type Session = NonNullable<Pane['session']>

function context (pane: Pane, resource: typeof connectionResource): string {
    const p: any = pane.profile
    const o = p?.options
    const i = p?.inventory
    const route = (pane as any).connectionChain as any[] | undefined
    if (route?.some(hop => !hop.open)) { throw new Error('SSH hop closed') }
    return JSON.stringify([
        resource(p ?? {}), p?.name, p?.environment, p?.privilege, p?.mode, p?.role,
        o?.username, o?.jumpHost, o?.trustContext, o?.privilege, o?.mode, o?.securityMode, o?.securityPolicy, o?.shellType,
        i?.source, i?.id, i?.tenant, i?.site, i?.vrf, i?.environment, i?.address, i?.bastion, i?.retired,
        route?.map(hop => [resource(hop.profile ?? {}), hop.authUsername, hop.securityPolicy,
            hop.security?.fingerprint, hop.security?.hostTrust, hop.security?.state]),
    ])
}

interface Selection {
    pane: Pane
    session: Session
    context: string
    hops: unknown[]
}

/** Window-local operator guard. Losing the selected session freezes input until explicit review. */
export class ReferenceMode {
    private selected: Selection|null = null
    private enabled = false
    private revision = 0

    constructor (private resource: typeof connectionResource) {}

    get active (): boolean { return this.enabled }
    get epoch (): number { return this.revision }

    select (pane: Pane): boolean {
        if (!pane.session?.open) { return false }
        try {
            const selection = { pane, session: pane.session, context: context(pane, this.resource), hops: [...((pane as any).connectionChain ?? [])] }
            this.selected = selection
            this.enabled = true
            this.revision++
            return true
        } catch { return false }
    }

    invalidate (pane: Pane): void {
        if (this.selected?.pane !== pane) { return }
        this.selected = null
        this.revision++
    }

    exit (): void {
        if (!this.enabled) { return }
        this.enabled = false
        this.selected = null
        this.revision++
    }

    status (pane: Pane): 'writable'|'reference'|'paused'|null {
        if (!this.enabled) { return null }
        const selection = this.selected
        if (!selection) { return 'paused' }
        const writer = selection.pane
        try {
            const hops = (writer as any).connectionChain ?? []
            if (selection.session.open && writer.session === selection.session &&
                hops.length === selection.hops.length && selection.hops.every((hop, i) => hops[i] === hop) &&
                context(writer, this.resource) === selection.context) {
                return pane === writer ? 'writable' : 'reference'
            }
        } catch { /* Unavailable profile or route requires a new selection. */ }
        this.invalidate(writer)
        return 'paused'
    }
}
