import { Component, ElementRef, Injector, NgZone, ViewChild } from '@angular/core'
import { Subscription } from 'rxjs'
import { BaseTabComponent, ConfigService, PlatformService } from 'ghostshell-core'
import { BaseTerminalTabComponent, SessionMiddleware } from 'ghostshell-terminal'
import { BYTES_PER_ROW, Direction, HexBuffer, asciiOf, dumpLines, hexOf, toCArray } from './hexDump'

const ROW_HEIGHT = 18

/** Sees the raw bytes in both directions, next to the session */
export class TapMiddleware extends SessionMiddleware {
    constructor (private tap: (dir: Direction, data: Buffer) => void) {
        super()
    }

    feedFromSession (data: Buffer): void {
        this.tap('in', data)
        super.feedFromSession(data)
    }

    feedFromTerminal (data: Buffer): void {
        this.tap('out', data)
        super.feedFromTerminal(data)
    }
}

function time (t: number): string {
    const d = new Date(t)
    return `${d.toTimeString().slice(0, 8)}.${String(d.getMilliseconds()).padStart(3, '0')}`
}

function escapeHtml (text: string): string {
    return text.replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c]!)
}

/** Hex view of a terminal's traffic (F-513) @hidden */
@Component({
    selector: 'hex-view-tab',
    template: `
        <div class="hex-toolbar">
            <button class="btn btn-sm me-1" [class.btn-primary]="paused" [class.btn-secondary]="!paused" (click)="paused = !paused">
                <i class="fas me-1" [class.fa-pause]="!paused" [class.fa-play]="paused"></i>{{ paused ? 'Resume' : 'Pause' }}
            </button>
            <select class="form-select form-select-sm me-1" style="width: auto" [ngModel]="filter" (ngModelChange)="setFilter($event)">
                <option value="both">Both directions</option>
                <option value="in">Received</option>
                <option value="out">Sent</option>
            </select>
            <button class="btn btn-sm btn-secondary me-1" (click)="copy('dump')">Copy dump</button>
            <button class="btn btn-sm btn-secondary me-1" (click)="copy('hex')">Copy hex</button>
            <button class="btn btn-sm btn-secondary me-1" (click)="copy('c')">Copy C array</button>
            <button class="btn btn-sm btn-secondary me-2" (click)="clear()">Clear</button>
            <span class="small text-muted">{{ status }}</span>
        </div>
        <div class="hex-scroller" #scroller (scroll)="onScroll()">
            <div class="hex-spacer" #spacer></div>
            <div class="hex-rows" #rows (mousedown)="onRowClick($event)"></div>
        </div>`,
})
export class HexViewTabComponent extends BaseTabComponent {
    private bound!: BaseTerminalTabComponent<any>
    hex: HexBuffer
    paused = false
    filter: Direction|'both' = 'both'
    status = ''
    @ViewChild('scroller', { 'static': true }) scroller: ElementRef<HTMLElement>
    @ViewChild('spacer', { 'static': true }) spacer: ElementRef<HTMLElement>
    @ViewChild('rows', { 'static': true }) rowsElement: ElementRef<HTMLElement>
    private selection: [number, number]|null = null
    private tap: TapMiddleware|null = null
    private session: any = null
    private follow = true
    private scheduled = false
    private subs: Subscription[] = []

    constructor (
        injector: Injector,
        private zone: NgZone,
        private platform: PlatformService,
        config: ConfigService,
    ) {
        super(injector)
        this.icon = 'fas fa-microchip'
        const megabytes = Number(config.store.power?.hexView?.limitMegabytes) || 4
        this.hex = new HexBuffer(Math.min(256, Math.max(1, megabytes)) * 1024 * 1024)
    }

    /** Set as a tab input, before the first render: the title must not change during it */
    set terminal (terminal: BaseTerminalTabComponent<any>) {
        this.bound = terminal
        this.setTitle(`Hex · ${terminal.title}`)
    }

    get terminal (): BaseTerminalTabComponent<any> {
        return this.bound
    }

    ngOnInit (): void {
        this.bind(this.terminal.session)
        this.subs.push(this.terminal.sessionChanged$.subscribe(session => this.bind(session)))
        this.subs.push(this.terminal.destroyed$.subscribe(() => this.bind(null)))
    }

    ngOnDestroy (): void {
        this.bind(null)
        this.subs.forEach(s => s.unsubscribe())
        super.ngOnDestroy()
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    async getRecoveryToken (): Promise<any> {
        return null
    }

    private bind (session: any): void {
        if (this.session && this.tap) {
            this.session.middleware.remove(this.tap)
        }
        this.session = session
        this.tap = null
        if (session?.middleware) {
            this.tap = new TapMiddleware((dir, data) => {
                if (!this.paused) {
                    this.hex.add(dir, Buffer.from(data))
                    this.schedule()
                }
            })
            session.middleware.unshift(this.tap)
        }
        this.schedule()
    }

    private schedule (): void {
        if (this.scheduled) {
            return
        }
        this.scheduled = true
        this.zone.runOutsideAngular(() => requestAnimationFrame(() => {
            this.scheduled = false
            this.render()
        }))
    }

    setFilter (filter: Direction|'both'): void {
        this.filter = filter
        this.hex.setFilter(filter)
        this.selection = null
        this.schedule()
    }

    clear (): void {
        this.hex.clear()
        this.selection = null
        this.schedule()
    }

    onScroll (): void {
        const s = this.scroller.nativeElement
        this.follow = s.scrollTop + s.clientHeight >= s.scrollHeight - ROW_HEIGHT * 2
        this.schedule()
    }

    onRowClick (event: MouseEvent): void {
        const row = (event.target as HTMLElement).closest('[data-row]') as HTMLElement|null
        if (!row) {
            return
        }
        const index = parseInt(row.dataset.row!, 10)
        this.selection = event.shiftKey && this.selection ? [this.selection[0], index] : [index, index]
        this.render()
    }

    private render (): void {
        const s = this.scroller.nativeElement
        const total = this.hex.rows
        this.spacer.nativeElement.style.height = `${total * ROW_HEIGHT}px`
        if (this.follow) {
            s.scrollTop = s.scrollHeight
        }
        const first = Math.max(0, Math.floor(s.scrollTop / ROW_HEIGHT))
        const count = Math.ceil(s.clientHeight / ROW_HEIGHT) + 2
        const [a, b] = this.selection ? [Math.min(...this.selection), Math.max(...this.selection)] : [-1, -2]
        const html: string[] = []
        for (let i = first; i < Math.min(total, first + count); i++) {
            const r = this.hex.row(i)!
            const bytes = r.chunk.data.subarray(r.start, r.start + BYTES_PER_ROW)
            const hex = hexOf(bytes.subarray(0, 8)) + (bytes.length > 8 ? '  ' + hexOf(bytes.subarray(8)) : '')
            html.push(`<div class="hex-row ${r.chunk.dir}${i >= a && i <= b ? ' selected' : ''}" data-row="${i}">`
                + `<span class="hex-time">${r.start === 0 ? time(r.chunk.time) : ''}</span>`
                + `<span class="hex-dir">${r.start === 0 ? r.chunk.dir === 'in' ? '◀ in' : '▶ out' : ''}</span>`
                + `<span class="hex-offset">${(r.chunk.offset + r.start).toString(16).padStart(8, '0')}</span>`
                + `<span class="hex-bytes">${hex.padEnd(49)}</span>`
                + `<span class="hex-ascii">${escapeHtml(asciiOf(bytes))}</span></div>`)
        }
        const rows = this.rowsElement.nativeElement
        rows.style.transform = `translateY(${first * ROW_HEIGHT}px)`
        rows.innerHTML = html.join('')
        const status = `${this.hex.bytes.toLocaleString()} bytes${this.hex.droppedBytes ? ` · ${this.hex.droppedBytes.toLocaleString()} older bytes dropped` : ''}${this.session ? '' : ' · not connected'}`
        if (status !== this.status) {
            this.zone.run(() => {
                this.status = status
            })
        }
    }

    copy (format: 'dump' | 'hex' | 'c'): void {
        const [a, b] = this.selection ?? [0, this.hex.rows - 1]
        const bytes = this.hex.bytesOf(a, b)
        const text = format === 'hex' ? hexOf(bytes) : format === 'c' ? toCArray(bytes) : dumpLines(bytes).join('\n')
        this.platform.setClipboard({ text })
    }
}
