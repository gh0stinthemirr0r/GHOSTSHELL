import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { ChildProcess, spawn } from 'child_process'
import { Component, Injectable, Injector } from '@angular/core'
import { BaseTabComponent, ConnectableProfile, NewTabParameters, PartialProfile, QuickConnectProfileProvider, ProfileSettingsComponent, connectionResource, requireManagedAccess } from 'ghostshell-core'
import { RdpOptions, freeRdpArguments, parseRdpAddress, rdpFile } from './launch'

export interface RdpProfile extends ConnectableProfile {
    options: RdpOptions
}

/** Remote desktop (F-603): the system client in its own window @hidden */
@Component({
    selector: 'rdp-tab',
    template: `
        <div class="toolbox-body p-4 h-100">
            <h4 class="mb-1"><i class="fas fa-desktop me-2"></i>{{ profile.name }}</h4>
            <div class="text-muted mb-3 font-monospace">{{ address }}</div>
            <div class="mb-3" [ngSwitch]="state">
                <div *ngSwitchCase="'running'">The remote desktop is open in {{ clientName }}, in its own window.</div>
                <div *ngSwitchCase="'ended'">The remote desktop session has ended.</div>
                <div *ngSwitchCase="'failed'" class="text-danger">{{ error }}</div>
            </div>
            <button class="btn btn-primary me-2" (click)="launch()" [disabled]="state === 'running'">Connect again</button>
            <div class="small text-muted mt-4">GHOSTSHELL starts the system's Remote Desktop client: an RDP session cannot run inside an Electron window. Credentials are asked for (and can be saved) by that client.</div>
        </div>`,
})
export class RdpTabComponent extends BaseTabComponent {
    private boundProfile!: RdpProfile
    state: 'running' | 'ended' | 'failed' = 'running'
    error = ''
    private child: ChildProcess|null = null

    constructor (injector: Injector) {
        super(injector)
        this.icon = 'fas fa-desktop'
    }

    get address (): string {
        const o = this.profile.options
        return `${o.user ? `${o.domain ? `${o.domain}\\` : ''}${o.user}@` : ''}${o.host}${o.port && o.port !== 3389 ? `:${o.port}` : ''}`
    }

    get clientName (): string {
        return process.platform === 'win32' ? 'Remote Desktop Connection' : process.platform === 'darwin' ? 'Microsoft Remote Desktop' : 'FreeRDP'
    }

    /** Set as a tab input, before the first render */
    set profile (profile: RdpProfile) {
        this.boundProfile = profile
        this.setTitle(profile.name)
    }

    get profile (): RdpProfile {
        return this.boundProfile
    }

    ngOnInit (): void {
        this.launch()
    }

    launch (): void {
        const o = this.profile.options
        this.state = 'running'
        try {
            requireManagedAccess('connect', connectionResource(this.profile))
            if (process.platform === 'win32') {
                const dir = path.join(os.tmpdir(), 'ghostshell-rdp')
                fs.mkdirSync(dir, { recursive: true })
                const file = path.join(dir, `${o.host.replace(/[^\w.-]+/g, '_')}-${Date.now()}.rdp`)
                fs.writeFileSync(file, rdpFile(o), 'utf-8')
                this.child = spawn('mstsc.exe', [file, ...o.admin ? ['/admin'] : []], { detached: true, stdio: 'ignore' })
                // the client reads the file at start; remove it soon after
                setTimeout(() => fs.rm(file, { force: true }, () => null), 20000)
            } else if (process.platform === 'darwin') {
                // every value is encoded: a host name must not add settings to the URL
                this.child = spawn('open', [`rdp://full%20address=s:${encodeURIComponent(`${o.host}:${o.port || 3389}`)}${o.user ? `&username=s:${encodeURIComponent(o.user)}` : ''}`])
            } else {
                this.child = spawn('xfreerdp', freeRdpArguments(o), { detached: true })
            }
            this.child.on('error', e => {
                this.state = 'failed'
                this.error = `Could not start ${this.clientName}: ${e.message}`
            })
            this.child.on('exit', () => {
                if (this.state === 'running') {
                    this.state = 'ended'
                }
            })
        } catch (e) {
            this.state = 'failed'
            this.error = String(e?.message ?? e)
        }
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    async getRecoveryToken (): Promise<any> {
        return null
    }
}

/** @hidden */
@Component({
    template: `
        <div class="form-line"><div class="header"><div class="title">Host</div></div>
            <input class="form-control" type="text" [(ngModel)]="profile.options.host" placeholder="server.example.com"></div>
        <div class="form-line"><div class="header"><div class="title">Port</div></div>
            <input class="form-control" type="number" [(ngModel)]="profile.options.port"></div>
        <div class="form-line"><div class="header"><div class="title">User</div></div>
            <input class="form-control" type="text" [(ngModel)]="profile.options.user"></div>
        <div class="form-line"><div class="header"><div class="title">Domain</div></div>
            <input class="form-control" type="text" [(ngModel)]="profile.options.domain"></div>
        <div class="form-line"><div class="header"><div class="title">Full screen</div></div>
            <toggle [(ngModel)]="profile.options.fullscreen"></toggle></div>
        <div class="form-line" *ngIf="!profile.options.fullscreen"><div class="header"><div class="title">Window size</div></div>
            <div class="d-flex"><input class="form-control me-2" type="number" [(ngModel)]="profile.options.width">
            <input class="form-control" type="number" [(ngModel)]="profile.options.height"></div></div>
        <div class="form-line"><div class="header"><div class="title">Use all monitors</div></div>
            <toggle [(ngModel)]="profile.options.multimon"></toggle></div>
        <div class="form-line"><div class="header"><div class="title">Gateway</div><div class="description">Remote Desktop Gateway host, if any</div></div>
            <input class="form-control" type="text" [(ngModel)]="profile.options.gateway"></div>
        <div class="form-line"><div class="header"><div class="title">Administrative session</div></div>
            <toggle [(ngModel)]="profile.options.admin"></toggle></div>
        <div class="form-line"><div class="header"><div class="title">Share the clipboard</div></div>
            <toggle [(ngModel)]="profile.options.redirectClipboard"></toggle></div>
        <div class="form-line"><div class="header"><div class="title">Share local drives</div></div>
            <toggle [(ngModel)]="profile.options.redirectDrives"></toggle></div>`,
})
export class RdpProfileSettingsComponent implements ProfileSettingsComponent<RdpProfile, RdpProfilesService> {
    profile: any
}

/** Remote desktop sessions (F-603); `user@host:port` in the connection picker connects or saves */
@Injectable()
export class RdpProfilesService extends QuickConnectProfileProvider<RdpProfile> {
    id = 'rdp'
    name = 'Remote desktop (RDP)'
    settingsComponent = RdpProfileSettingsComponent
    configDefaults = {
        options: {
            host: '', port: 3389, user: '', domain: '', fullscreen: false, width: 1600, height: 900, multimon: false,
            gateway: '', admin: false, redirectClipboard: true, redirectDrives: false,
        },
    }

    async getBuiltinProfiles (): Promise<PartialProfile<RdpProfile>[]> {
        return [{
            id: 'rdp:template',
            type: 'rdp',
            name: 'Remote desktop (RDP)',
            icon: 'fas fa-desktop',
            options: { ...this.configDefaults.options },
            isBuiltin: true,
            isTemplate: true,
        }]
    }

    async getNewTabParameters (profile: RdpProfile): Promise<NewTabParameters<BaseTabComponent>> {
        return { type: RdpTabComponent, inputs: { profile } } as any
    }

    getDescription (profile: PartialProfile<RdpProfile>): string {
        return `${profile.options?.user ? `${profile.options.user}@` : ''}${profile.options?.host ?? ''}`
    }

    getSuggestedName (profile: RdpProfile): string|null {
        return profile.options.host ? this.getDescription(profile) : null
    }

    quickConnect (query: string): PartialProfile<RdpProfile>|null {
        const address = parseRdpAddress(query)
        if (!address) {
            return null
        }
        return {
            name: query.trim(),
            type: 'rdp',
            options: { ...this.configDefaults.options, ...address } as any,
        }
    }

    intoQuickConnectString (profile: RdpProfile): string|null {
        const o = profile.options
        const user = o.user ? (o.domain ? o.domain + '\\' : '') + o.user + '@' : ''
        const host = o.host.includes(':') ? `[${o.host}]` : o.host
        return `${user}${host}${o.port && o.port !== 3389 ? `:${o.port}` : ''}`
    }
}
