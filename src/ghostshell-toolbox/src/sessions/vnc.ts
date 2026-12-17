import * as net from 'net'
import { Component, ElementRef, Injectable, Injector, NgZone, ViewChild } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import {
    BaseTabComponent, ConnectableProfile, NewTabParameters, PartialProfile, PlatformService, ProfileSettingsComponent,
    PromptModalComponent, QuickConnectProfileProvider, VaultService, connectionResource, requireManagedAccess,
} from 'ghostshell-core'
import { CTRL_ALT_DEL, RfbClient, buttonMask, keysymFor } from './rfb'
import { parseVncAddress } from './launch'

export interface VncProfile extends ConnectableProfile {
    options: {
        host: string
        port: number
        shared: boolean
        viewOnly: boolean
        scale: 'fit' | 'actual'
        clipboard: boolean
    }
}

const SECRET_TYPE = 'vnc:password'

/** Embedded VNC viewer (F-603) @hidden */
@Component({
    selector: 'vnc-tab',
    template: `
        <div class="vnc-toolbar">
            <i class="fas fa-display me-2"></i>
            <span class="vnc-name">{{ desktopName || profile.name }}</span>
            <span class="text-muted ms-2 small">{{ statusText }}</span>
            <span class="badge bg-warning text-dark ms-2" *ngIf="state === 'connected'" title="VNC does not encrypt the session. Use it on trusted networks, or tunnel it through an SSH port forward.">Unencrypted</span>
            <span class="ms-auto"></span>
            <button class="btn btn-sm btn-secondary me-1" (click)="sendCtrlAltDel()" [disabled]="state !== 'connected' || viewOnly">Ctrl+Alt+Del</button>
            <button class="btn btn-sm btn-secondary me-1" (click)="sendClipboard()" [disabled]="state !== 'connected' || viewOnly" title="Send the local clipboard text to the remote clipboard"><i class="fas fa-paste"></i></button>
            <button class="btn btn-sm me-1" [class.btn-primary]="viewOnly" [class.btn-secondary]="!viewOnly" (click)="viewOnly = !viewOnly" title="View only"><i class="fas fa-eye"></i></button>
            <button class="btn btn-sm btn-secondary me-1" (click)="toggleScale()" [title]="scale === 'fit' ? 'Scaled to fit: show actual size' : 'Actual size: scale to fit'">
                <i class="fas" [class.fa-compress]="scale === 'fit'" [class.fa-expand]="scale !== 'fit'"></i>
            </button>
            <button class="btn btn-sm btn-secondary" (click)="connect()" *ngIf="state === 'closed' || state === 'failed'">Reconnect</button>
        </div>
        <div class="vnc-viewport" #viewport tabindex="0" [class.fit]="scale === 'fit'"
            (keydown)="onKey($event, true)" (keyup)="onKey($event, false)" (blur)="releaseKeys()" (focus)="onFocus()">
            <canvas #canvas (mousedown)="onMouse($event)" (mouseup)="onMouse($event)" (mousemove)="onMouse($event)"
                (wheel)="onWheel($event)" (contextmenu)="$event.preventDefault()"></canvas>
            <div class="vnc-overlay" *ngIf="state !== 'connected'">
                <div *ngIf="state === 'connecting'"><i class="fas fa-circle-notch fa-spin me-2"></i>Connecting to {{ profile.options.host }}:{{ profile.options.port }}…</div>
                <div *ngIf="state === 'closed'">The session has ended.</div>
                <div *ngIf="state === 'failed'" class="text-danger">{{ error }}</div>
            </div>
        </div>`,
})
export class VncTabComponent extends BaseTabComponent {
    private boundProfile!: VncProfile
    state: 'connecting' | 'connected' | 'closed' | 'failed' = 'connecting'
    error = ''
    desktopName = ''
    viewOnly = false
    scale: 'fit' | 'actual' = 'fit'
    @ViewChild('canvas', { 'static': true }) canvasRef: ElementRef<HTMLCanvasElement>
    @ViewChild('viewport', { 'static': true }) viewportRef: ElementRef<HTMLElement>
    private client: RfbClient|null = null
    private context: CanvasRenderingContext2D|null = null
    private heldKeys = new Map<string, number>()
    private buttons = 0
    private wheelDelta = 0
    private lastClipboard = ''
    private usedSavedPassword = false
    private resizeObserver: ResizeObserver|null = null

    constructor (
        injector: Injector,
        private zone: NgZone,
        private ngbModal: NgbModal,
        private vault: VaultService,
        private platform: PlatformService,
    ) {
        super(injector)
        this.icon = 'fas fa-display'
    }

    get statusText (): string {
        if (this.state !== 'connected' || !this.client) {
            return ''
        }
        return `${this.client.width}×${this.client.height} · RFB ${this.client.version}`
    }

    /** Set as a tab input, before the first render */
    set profile (profile: VncProfile) {
        this.boundProfile = profile
        this.setTitle(profile.name)
    }

    get profile (): VncProfile {
        return this.boundProfile
    }

    ngOnInit (): void {
        this.viewOnly = !!this.profile.options.viewOnly
        this.scale = this.profile.options.scale === 'actual' ? 'actual' : 'fit'
        this.focused$.subscribe(() => setTimeout(() => this.viewportRef.nativeElement.focus()))
        this.resizeObserver = new ResizeObserver(() => this.layout())
        this.resizeObserver.observe(this.viewportRef.nativeElement)
        this.connect()
    }

    ngOnDestroy (): void {
        this.resizeObserver?.disconnect()
        this.client?.close()
        super.ngOnDestroy()
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    async getRecoveryToken (): Promise<any> {
        return null
    }

    private get secretKey (): any {
        return { host: this.profile.options.host, port: this.profile.options.port }
    }

    private async askPassword (): Promise<string|null> {
        if (this.vault.isEnabled() && !this.usedSavedPassword) {
            const saved = await this.vault.getSecret(SECRET_TYPE, this.secretKey).catch(() => null)
            if (saved) {
                this.usedSavedPassword = true
                return saved.value
            }
        }
        this.usedSavedPassword = false
        return this.zone.run(async () => {
            const modal = this.ngbModal.open(PromptModalComponent)
            modal.componentInstance.prompt = `VNC password for ${this.profile.options.host}`
            modal.componentInstance.password = true
            modal.componentInstance.showRememberCheckbox = this.vault.isEnabled()
            const result = await modal.result.catch(() => null)
            if (!result) {
                return null
            }
            if (result.remember && this.vault.isEnabled()) {
                await this.vault.removeSecret(SECRET_TYPE, this.secretKey).catch(() => null)
                await this.vault.addSecret({ type: SECRET_TYPE, key: this.secretKey, value: result.value })
            }
            return result.value as string
        })
    }

    connect (): void {
        try { requireManagedAccess('connect', connectionResource(this.profile)) } catch (error) {
            this.error = error.message
            return
        }
        this.client?.close()
        this.state = 'connecting'
        this.error = ''
        const { host, port } = this.profile.options
        this.zone.runOutsideAngular(() => {
            const socket = net.connect({ host, port: port || 5900 })
            socket.setNoDelay(true)
            socket.setTimeout(15000, () => socket.destroy(new Error('The server did not answer')))
            const client = new RfbClient(socket, {
                resize: (width, height, name) => {
                    const canvas = this.canvasRef.nativeElement
                    canvas.width = width
                    canvas.height = height
                    this.context = canvas.getContext('2d', { alpha: false })
                    this.context!.fillStyle = '#000'
                    this.context!.fillRect(0, 0, width, height)
                    this.zone.run(() => {
                        socket.setTimeout(0)
                        this.desktopName = name
                        this.state = 'connected'
                        this.setTitle(name ? `${this.profile.name} · ${name}` : this.profile.name)
                    })
                    this.layout()
                },
                rect: (x, y, w, h, rgba) => this.context?.putImageData(new ImageData(rgba, w, h), x, y),
                copy: (sx, sy, x, y, w, h) => this.context?.drawImage(this.canvasRef.nativeElement, sx, sy, w, h, x, y, w, h),
                bell: () => this.displayActivity(),
                clipboard: text => {
                    if (this.profile.options.clipboard) {
                        this.lastClipboard = text
                        this.platform.setClipboard({ text })
                    }
                },
            }, {
                shared: this.profile.options.shared,
                password: () => this.askPassword(),
            })
            this.client = client
            client.run().then(() => this.zone.run(() => {
                if (this.client === client) {
                    this.state = 'closed'
                }
            }), error => this.zone.run(() => {
                if (this.client !== client) {
                    return
                }
                if (/Authentication failed/.test(error.message) && this.usedSavedPassword) {
                    this.vault.removeSecret(SECRET_TYPE, this.secretKey).catch(() => null)
                    this.usedSavedPassword = true
                    this.error = `${error.message}. The saved password was removed; reconnect to enter it again.`
                } else {
                    this.error = error.message === 'Cancelled' ? 'Connection cancelled.' : error.message
                }
                this.state = 'failed'
            }))
        })
    }

    toggleScale (): void {
        this.scale = this.scale === 'fit' ? 'actual' : 'fit'
        setTimeout(() => this.layout())
    }

    /** Fit: the whole desktop, never enlarged past one remote pixel per screen pixel. Actual: one per screen pixel. */
    private layout (): void {
        const canvas = this.canvasRef.nativeElement
        const viewport = this.viewportRef.nativeElement
        if (!canvas.width || !canvas.height) {
            return
        }
        const pixel = 1 / (window.devicePixelRatio || 1)
        const s = this.scale === 'fit'
            ? Math.min(viewport.clientWidth / canvas.width, viewport.clientHeight / canvas.height, pixel)
            : pixel
        canvas.style.width = `${Math.floor(canvas.width * s)}px`
        canvas.style.height = `${Math.floor(canvas.height * s)}px`
    }

    private position (event: MouseEvent): { x: number, y: number } {
        const canvas = this.canvasRef.nativeElement
        const r = canvas.getBoundingClientRect()
        return {
            x: (event.clientX - r.left) / r.width * canvas.width,
            y: (event.clientY - r.top) / r.height * canvas.height,
        }
    }

    onMouse (event: MouseEvent): void {
        if (event.type === 'mousedown') {
            this.viewportRef.nativeElement.focus()
        }
        if (!this.client || this.state !== 'connected' || this.viewOnly) {
            return
        }
        event.preventDefault()
        this.buttons = buttonMask(event.buttons)
        const { x, y } = this.position(event)
        this.client.pointer(this.buttons, x, y)
    }

    onWheel (event: WheelEvent): void {
        if (!this.client || this.state !== 'connected' || this.viewOnly) {
            return
        }
        event.preventDefault()
        this.wheelDelta += event.deltaMode === 0 ? event.deltaY : event.deltaY * 40
        const { x, y } = this.position(event)
        while (Math.abs(this.wheelDelta) >= 40) {
            const bit = this.wheelDelta < 0 ? 8 : 16
            this.client.pointer(this.buttons | bit, x, y)
            this.client.pointer(this.buttons, x, y)
            this.wheelDelta -= Math.sign(this.wheelDelta) * 40
        }
    }

    onKey (event: KeyboardEvent, down: boolean): void {
        if (!this.client || this.state !== 'connected' || this.viewOnly) {
            return
        }
        event.preventDefault()
        event.stopPropagation()
        if (down) {
            const keysym = keysymFor(event.key, event.code)
            if (keysym === null) {
                return
            }
            this.heldKeys.set(event.code || event.key, keysym)
            this.client.key(keysym, true)
        } else {
            const keysym = this.heldKeys.get(event.code || event.key) ?? keysymFor(event.key, event.code)
            this.heldKeys.delete(event.code || event.key)
            if (keysym !== null) {
                this.client.key(keysym, false)
            }
        }
    }

    /** Leaving the viewer must not leave modifiers held down on the remote */
    releaseKeys (): void {
        for (const keysym of this.heldKeys.values()) {
            this.client?.key(keysym, false)
        }
        this.heldKeys.clear()
    }

    async onFocus (): Promise<void> {
        if (this.profile.options.clipboard && this.state === 'connected' && !this.viewOnly) {
            const client = this.client
            const text = await this.platform.readClipboard()
            if (!this.profile.options.clipboard || this.viewOnly || client !== this.client || this.state !== 'connected') { return }
            if (text && text !== this.lastClipboard) {
                this.lastClipboard = text
                this.client?.clipboard(text)
            }
        }
    }

    async sendClipboard (): Promise<void> {
        const client = this.client
        const text = await this.platform.readClipboard()
        if (this.viewOnly || client !== this.client || this.state !== 'connected') { return }
        this.lastClipboard = text
        this.client?.clipboard(text)
    }

    sendCtrlAltDel (): void {
        for (const k of CTRL_ALT_DEL) {
            this.client?.key(k, true)
        }
        for (const k of [...CTRL_ALT_DEL].reverse()) {
            this.client?.key(k, false)
        }
        this.viewportRef.nativeElement.focus()
    }
}

/** @hidden */
@Component({
    template: `
        <div class="form-line"><div class="header"><div class="title">Host</div></div>
            <input class="form-control" type="text" [(ngModel)]="profile.options.host"></div>
        <div class="form-line"><div class="header"><div class="title">Port</div><div class="description">5900 is display :0</div></div>
            <input class="form-control" type="number" [(ngModel)]="profile.options.port"></div>
        <div class="form-line"><div class="header"><div class="title">Share the desktop</div><div class="description">Let other viewers stay connected</div></div>
            <toggle [(ngModel)]="profile.options.shared"></toggle></div>
        <div class="form-line"><div class="header"><div class="title">View only</div></div>
            <toggle [(ngModel)]="profile.options.viewOnly"></toggle></div>
        <div class="form-line"><div class="header"><div class="title">Scaling</div></div>
            <select class="form-control" [(ngModel)]="profile.options.scale">
                <option value="fit">Scale to fit</option>
                <option value="actual">Actual size</option>
            </select></div>
        <div class="form-line"><div class="header"><div class="title">Share the clipboard</div><div class="description">Text only</div></div>
            <toggle [(ngModel)]="profile.options.clipboard"></toggle></div>
        <div class="alert alert-warning mt-3 mb-0">VNC sessions are not encrypted and VNC passwords are weak. Use VNC on trusted networks, or reach the server through an SSH profile's port forward and connect this profile to the local end. Saved passwords are kept in GhostVault.</div>`,
})
export class VncProfileSettingsComponent implements ProfileSettingsComponent<VncProfile, VncProfilesService> {
    profile: any
}

/** VNC sessions (F-603) */
@Injectable({ providedIn: 'root' })
export class VncProfilesService extends QuickConnectProfileProvider<VncProfile> {
    id = 'vnc'
    name = 'VNC'
    settingsComponent = VncProfileSettingsComponent
    configDefaults = {
        options: { host: '', port: 5900, shared: true, viewOnly: false, scale: 'fit', clipboard: true },
    }

    async getBuiltinProfiles (): Promise<PartialProfile<VncProfile>[]> {
        return [{
            id: 'vnc:template',
            type: 'vnc',
            name: 'VNC session',
            icon: 'fas fa-display',
            options: { ...this.configDefaults.options } as any,
            isBuiltin: true,
            isTemplate: true,
        }]
    }

    async getNewTabParameters (profile: VncProfile): Promise<NewTabParameters<BaseTabComponent>> {
        return { type: VncTabComponent, inputs: { profile } } as any
    }

    getDescription (profile: PartialProfile<VncProfile>): string {
        return `${profile.options?.host ?? ''}:${profile.options?.port ?? 5900}`
    }

    quickConnect (query: string): PartialProfile<VncProfile>|null {
        const address = parseVncAddress(query)
        if (!address) {
            return null
        }
        return {
            name: query,
            type: 'vnc',
            options: { ...this.configDefaults.options, ...address } as any,
        }
    }

    intoQuickConnectString (profile: VncProfile): string|null {
        return `${profile.options.host}::${profile.options.port}`
    }
}
