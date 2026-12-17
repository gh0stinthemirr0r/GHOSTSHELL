import { Component, Injector, Input } from '@angular/core'
import { BaseTabComponent, PlatformService, VaultService } from 'ghostshell-core'
import { PowerService } from '../power.service'
import { AccessAction, label, reviewPane, SessionRow } from '../sessionReview'

@Component({
    selector: 'session-review-tab',
    template: `
    <main>
        <header>
            <h2>Session access</h2>
            <button class="btn btn-sm btn-secondary" (click)="refresh()">Refresh</button>
        </header>
        <p>This window only · Refreshes every 3 seconds. Ending a session does not revoke credentials at the issuer or guarantee that remote processes stop.</p>
        <p role="status" *ngIf="message">{{message}}</p>
        <p *ngIf="!rows.length">No terminal sessions in this window.</p>
        <article *ngFor="let r of rows; trackBy: byID">
            <header>
                <strong>#{{r.id}} · {{r.title}}</strong>
                <span>{{r.open ? 'Open' : 'Inactive'}} · {{r.scope}}</span>
                <button *ngIf="r.canEnd" [disabled]="busy" class="btn btn-sm btn-outline-danger" (click)="end(r)">End session</button>
            </header>
            <div class="line" *ngIf="r.session">
                <label>Incident <input #ticket [value]="power.accessLedger.ticket(r.session)" autocomplete="off" spellcheck="false"
                    maxlength="64" placeholder="Ticket ID" (keydown.enter)="link(r,ticket.value)"></label>
                <button class="btn btn-sm btn-secondary" (click)="link(r,ticket.value)">Link</button>
                <button *ngIf="power.accessLedger.ticket(r.session)" class="btn btn-sm btn-secondary" (click)="link(r,''); ticket.value=''">Unlink</button>
                <small>Cleared on lock or session replacement</small>
            </div>
            <div class="line">
                <span>Recording · {{r.recording}}</span>
                <button *ngIf="r.recording !== 'Off'" [disabled]="busy" class="btn btn-sm btn-secondary" (click)="stopRecording(r)">Stop recording</button>
                <ng-container *ngIf="r.type === 'local'">
                    <span>Observer · {{r.observer ? r.observer.actor || 'None' : 'Unavailable'}}</span>
                    <span *ngIf="r.observer?.actor">{{r.observer?.seconds}}s remaining</span>
                    <button *ngIf="r.observer?.actor && r.observer?.version != null" [disabled]="busy" class="btn btn-sm btn-secondary" (click)="revoke(r)">Revoke observer</button>
                </ng-container>
            </div>
            <section *ngFor="let hop of r.hops">
                <strong>{{hop.name}} · {{hop.online ? 'Connected' : 'Disconnected'}}</strong>
                <div>{{hop.forwarding}}</div>
                <div>Expiry · {{hop.expiries}}</div>
                <div *ngIf="!hop.listeners.length">No registered listeners</div>
                <div class="line" *ngFor="let port of hop.listeners">
                    <code>{{port.title}}</code>
                    <button *ngIf="port.enabled" [disabled]="busy" class="btn btn-sm btn-secondary" (click)="stopPort(r,port)">Stop listener</button>
                    <small *ngIf="!port.enabled">Shared, jump or inactive transport · View only</small>
                </div>
            </section>
        </article>
        <p>Only GHOSTSHELL-managed SSH forwarding and local observers are visible. User certificate expiry is available for identified agent certificates. Unknown expiry does not imply permanent access.</p>
        <details>
            <summary>Review activity · {{power.accessLedger.events.length}}</summary>
            <p>Last 100 actions in this window, in memory. Cleared on reload. Identifiers and credential values are excluded.</p>
            <div *ngFor="let event of power.accessLedger.events">
                {{event.time}} · #{{event.id}} · {{event.action}} · {{event.result}}
            </div>
        </details>
    </main>`,
    styles: [`
        :host { display:block; overflow:auto; height:100%; width:100%; }
        main { max-width:1000px; margin:auto; padding:24px; overflow-wrap:anywhere; }
        h2 { font-size:1.45rem; margin:0; }
        article { margin:16px 0; border:1px solid #9980ea5e; border-inline-start:3px solid #a896ff; border-radius:8px; background:#798de50b; padding:14px; }
        header,.line { display:flex; align-items:center; flex-wrap:wrap; gap:10px; }
        header { margin-bottom:12px; }
        header strong { font-size:1.1em; }
        header button { margin-inline-start:auto; }
        section { border-top:1px solid #908ac745; margin-top:12px; padding-top:10px; line-height:1.65; }
        section strong,code { color:#73ebe0; }
        p,small { opacity:.84; }
        .line { margin-top:8px; }
        label { margin:0; }
        input { padding:4px 8px; color:inherit; background:transparent; border:1px solid #9980ea80; border-radius:4px; }
        summary { cursor:pointer; }
    `],
})
export class SessionReviewTabComponent extends BaseTabComponent {
    @Input() preferred?: BaseTabComponent
    rows: SessionRow[] = []
    busy = false
    message = ''
    private revision = 0
    private disposed = false

    constructor (injector: Injector, public power: PowerService, private platform: PlatformService, private vault: VaultService) {
        super(injector)
        this.setTitle('Session access')
        this.icon = 'fas fa-user-shield'
        this.focused$.subscribe(() => { void this.refresh() })
        const timer = setInterval(() => { if (this.hasFocus) { void this.refresh() } }, 3000)
        const locked = vault.locked$.subscribe(() => { this.revision++; this.rows = []; this.message = '' })
        this.destroyed$.subscribe(() => { this.disposed = true; clearInterval(timer); locked.unsubscribe() })
    }

    async getRecoveryToken (): Promise<null> { return null }
    byID (_: number, row: SessionRow): number { return row.id }

    async refresh (): Promise<void> {
        if (this.disposed) { return }
        const revision = ++this.revision
        const tools = [...this.power.panes.values()].sort((a, b) => Number(b.terminal === this.preferred) - Number(a.terminal === this.preferred))
        const rows = await Promise.all(tools.map(async tool => {
            const row = reviewPane(tool, this.power.accessLedger)
            if (row.pty && row.open) {
                try {
                    const grant = await require('electron').ipcRenderer.invoke('pty:observer', row.pty, 'review')
                    row.observer = { actor: label(grant.actor) || null, seconds: grant.seconds, version: grant.version }
                } catch { /* Missing or closed PTY. Never request an invitation from review. */ }
            }
            return row
        }))
        if (!this.disposed && revision === this.revision) { this.rows = rows }
    }

    private current (row: SessionRow): boolean {
        return !this.disposed && this.power.panes.get(row.tools.terminal) === row.tools && row.valid()
    }

    link (row: SessionRow, ticket: string): void {
        if (!this.current(row)) { this.message = 'Session changed. Refresh and review again.'; return }
        try {
            this.power.accessLedger.link(row.session, ticket.trim())
            this.message = ticket.trim() ? 'Incident linked for this session.' : 'Incident unlinked.'
        } catch { this.message = 'Use an incident ID of up to 64 letters, digits, dots, slashes, underscores or hyphens.' }
    }

    private async apply (row: SessionRow, action: AccessAction, detail: string, valid: () => boolean, perform: () => Promise<void>): Promise<void> {
        if (this.busy) { return }
        this.busy = true
        const epoch = this.vault.lockEpoch
        try {
            const result = await this.power.accessLedger.run(row.id, action,
                () => epoch === this.vault.lockEpoch && this.current(row) && valid(),
                async () => (await this.platform.showMessageBox({
                    type: 'warning', buttons: [action, 'Cancel'], defaultId: 1, cancelId: 1,
                    message: action + ' · #' + row.id + ' · ' + row.title + '?', detail: row.scope + '\n' + detail,
                })).response === 0, perform)
            this.message = result === 'Changed' ? 'Session or access changed. Review again.' : action + ' · ' + result
        } finally { this.busy = false; await this.refresh() }
    }

    async end (row: SessionRow): Promise<void> {
        await this.apply(row, 'End session', 'Unsaved work may be lost. Shared SSH connections remain available to other sessions.',
            () => row.canEnd && row.session.open, row.end)
    }

    async stopRecording (row: SessionRow): Promise<void> {
        await this.apply(row, 'Stop recording', 'Existing records will be retained.', row.recordingValid, async () => row.tools.stopLogging())
    }

    async revoke (row: SessionRow): Promise<void> {
        const grant = row.observer
        if (!grant?.actor || grant.version == null) { return }
        await this.apply(row, 'Revoke observer', grant.actor, () => row.session.open,
            async () => require('electron').ipcRenderer.invoke('pty:observer', row.pty, 'revoke-reviewed', grant.version))
    }

    async stopPort (row: SessionRow, port: any): Promise<void> {
        await this.apply(row, 'Stop listener', port.title + '\nEstablished connections may remain active.',
            () => row.session.open && port.valid(), port.stop)
    }
}
