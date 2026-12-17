import { createHash } from 'crypto'
/** A reviewed tab can survive a disconnect while its underlying session changes. */
export interface WritableTarget {
    title: string
    profile?: {
        name?: string
        environment?: string
        inventory?: { tenant: string, site: string, vrf: string, environment: string } | null
        options?: { host?: string, port?: number|string, user?: string }
    }
    session: { open: boolean } | null
    inputBlocked?: boolean
    inputEpoch?: number
    sendInput (text: string): void
}

/** Use saved identity fields only. Prompt and title are terminal-controlled. */
export function draftScope (terminal: WritableTarget): string {
    const p: any = terminal.profile ?? {}
    const o = p.options ?? {}
    const i = p.inventory ?? {}
    const route = [i.source, i.tenant, i.site, i.vrf, i.assetId, i.id, p.environment || i.environment, p.id,
        p.type, o.host, o.port, o.user, o.username, o.jumpHost, o.command, o.shellType, o.privilege, o.mode,
        o.securityMode, o.securityPolicy, o.trustContext, p.privilege, p.mode, p.role, i.bastion, i.role, i.peer,
        o.proxyCommand, o.httpProxyHost, o.httpProxyPort, o.socksProxyHost, o.socksProxyPort,
        (terminal as any).sshSession?.authUsername]
    // Preserve pre-platform scope IDs only for profiles that still have no platform.
    if (i.platform) { route.push('platform', i.platform) }
    return createHash('sha256').update(JSON.stringify(['draft', ...route])).digest('hex')
}

/** Make paste controls and bidi overrides legible in the review dialog. */
export function previewInput (text: string): string {
    return text.replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g,
        character => character === '\r' ? '⏎\n' : `[U+${character.charCodeAt(0).toString(16).toUpperCase().padStart(4,'0')}]`)
}

export function freezeTargets<T extends WritableTarget> (targets: T[]) {
    return targets.map((terminal, index) => {
        const profile = terminal.profile
        const inv = profile?.inventory
        const options = profile?.options
        const endpoint = [options?.user, options?.host].filter(Boolean).join('@') + (options?.port ? `:${options.port}` : '')
        const context = [inv?.tenant, inv?.site, inv?.vrf, profile?.environment || inv?.environment || 'environment unknown']
        const name = [profile?.name || terminal.title, endpoint, ...context].filter(Boolean).join(' · ')
        if (terminal.inputBlocked) { throw new Error('Reference pane is read-only. Choose the intended terminal before sending.') }
        return { terminal, session: terminal.session, inputEpoch: terminal.inputEpoch, context: draftScope(terminal), name: `${index + 1}. ${name}` }
    })
}

export function assertReviewed (target: ReturnType<typeof freezeTargets>[number]): void {
    if (target.terminal.inputBlocked || target.inputEpoch !== target.terminal.inputEpoch) {
        throw new Error('Reference mode changed or input is blocked. Review targets again.')
    }
    if (!target.session?.open || target.terminal.session !== target.session || draftScope(target.terminal) !== target.context) {
        throw new Error(`${target.name} disconnected or changed session`)
    }
}

export function writeReviewed (target: ReturnType<typeof freezeTargets>[number], text: string): void {
    assertReviewed(target)
    target.terminal.sendInput(text)
}
