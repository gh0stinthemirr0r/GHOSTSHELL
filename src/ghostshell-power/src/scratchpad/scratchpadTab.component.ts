import { Component, ElementRef, Injector, ViewChild } from '@angular/core'
import { AppService, BaseTabComponent, ConfigService, NotificationsService, PlatformService, SplitTabComponent } from 'ghostshell-core'
import { BaseTerminalTabComponent } from 'ghostshell-terminal'
import { linesToSend } from './sendLines'
import { PowerService } from '../power.service'
import { writeReviewed } from '../reviewTargets'

/** Scratchpad (F-513): a plain-text pad whose lines go to terminals at a set pace @hidden */
@Component({
    selector: 'scratchpad-tab',
    template: `
        <div class="scratchpad-toolbar">
            <button class="btn btn-sm btn-primary me-1" (click)="send('line')" [disabled]="sending" title="Send the line at the cursor and move to the next one (Ctrl+Enter)">Send line</button>
            <button class="btn btn-sm btn-secondary me-1" (click)="send('selection')" [disabled]="sending">Send selection</button>
            <button class="btn btn-sm btn-secondary me-2" (click)="send('all')" [disabled]="sending">Send all</button>
            <button class="btn btn-sm btn-danger me-2" (click)="sending = false" *ngIf="sending">Stop</button>
            <select class="form-select form-select-sm me-2" style="width: auto" [(ngModel)]="target">
                <option value="last">To the last terminal</option>
                <option value="all">To every terminal</option>
            </select>
            <span class="small text-muted me-1">every</span>
            <input class="form-control form-control-sm me-2" type="number" min="0" max="60000" style="width: 6em" [(ngModel)]="pacing" title="Milliseconds between lines">
            <span class="small text-muted me-3">ms</span>
            <label class="small me-2"><input type="checkbox" class="form-check-input me-1" [(ngModel)]="wrap">Wrap</label>
            <label class="small me-3"><input type="checkbox" class="form-check-input me-1" [(ngModel)]="locked">Lock</label>
            <button class="btn btn-sm btn-secondary me-1" (click)="open()" title="Open a text file"><i class="fas fa-folder-open"></i></button>
            <button class="btn btn-sm btn-secondary" (click)="save()" title="Save to a file"><i class="fas fa-save"></i></button>
            <span class="small text-muted ms-auto">{{ targetName }}</span>
        </div>
        <div class="scratchpad-body">
            <pre class="scratchpad-gutter" #gutter *ngIf="!wrap">{{ lineNumbers }}</pre>
            <textarea #editor class="scratchpad-editor" spellcheck="false" [class.wrap]="wrap" [readonly]="locked"
                [(ngModel)]="text" (scroll)="syncGutter()" (keydown)="onKey($event)"
                placeholder="Paste a change plan or commands here. Send line steps through it one line at a time."></textarea>
        </div>`,
})
export class ScratchpadTabComponent extends BaseTabComponent {
    text = ''
    wrap = false
    locked = false
    target: 'last' | 'all' = 'last'
    pacing = 300
    sending = false
    @ViewChild('editor', { 'static': true }) editor: ElementRef<HTMLTextAreaElement>
    @ViewChild('gutter') gutter?: ElementRef<HTMLElement>

    constructor (
        injector: Injector,
        private app: AppService,
        private platform: PlatformService,
        private notifications: NotificationsService,
        private power: PowerService,
        config: ConfigService,
    ) {
        super(injector)
        this.setTitle('Scratchpad')
        this.icon = 'fas fa-sticky-note'
        this.pacing = Number(config.store.power?.scratchpad?.pacingMs ?? 300)
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    async getRecoveryToken (): Promise<any> {
        // not kept between runs: it may hold secrets; save it explicitly
        return null
    }

    get lineNumbers (): string {
        const n = this.text.split('\n').length
        return Array.from({ length: n }, (_, i) => i + 1).join('\n')
    }

    syncGutter (): void {
        if (this.gutter) {
            this.gutter.nativeElement.scrollTop = this.editor.nativeElement.scrollTop
        }
    }

    private terminals (): BaseTerminalTabComponent<any>[] {
        const panes = (tab: BaseTabComponent) => tab instanceof SplitTabComponent ? tab.getAllTabs() : [tab]
        if (this.target === 'all') {
            return this.app.tabs.flatMap(panes).filter((t): t is BaseTerminalTabComponent<any> => t instanceof BaseTerminalTabComponent)
        }
        for (const tab of this.app.mruTabs) {
            // the focused pane, or another terminal pane of the same split (beside a hex view, say)
            const focused = tab instanceof SplitTabComponent ? tab.getFocusedTab() : tab
            const terminal = focused instanceof BaseTerminalTabComponent ? focused : panes(tab).find(t => t instanceof BaseTerminalTabComponent)
            if (terminal instanceof BaseTerminalTabComponent) {
                return [terminal]
            }
        }
        return []
    }

    get targetName (): string {
        const targets = this.terminals()
        return this.target === 'all' ? `${targets.length} terminals` : targets[0] ? `→ ${targets[0].title}` : 'no terminal open'
    }

    onKey (event: KeyboardEvent): void {
        if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
            event.preventDefault()
            this.send('line')
        }
    }

    /** read through a method: Stop changes it while a send awaits */
    private isSending (): boolean {
        return this.sending
    }

    async send (kind: 'selection' | 'line' | 'all'): Promise<void> {
        const editor = this.editor.nativeElement
        const { lines, nextCursor } = linesToSend(this.text, editor.selectionStart, editor.selectionEnd, kind)
        if (this.sending || !lines.length) { return }
        this.sending = true
        try {
            const targets = await this.power.reviewTargets(this.terminals(), lines.join('\n'), 'scratchpad', lines.length > 1)
            if (!targets.length) { return }
            for (let i = 0; i < lines.length && this.isSending(); i++) {
                for (const t of targets) {
                    writeReviewed(t, lines[i] + '\r')
                }
                if (i < lines.length - 1 && this.pacing > 0) {
                    await new Promise(resolve => setTimeout(resolve, this.pacing))
                }
            }
        } catch (error) {
            this.notifications.error('Scratchpad stopped', String(error))
            return
        } finally {
            this.sending = false
        }
        if (nextCursor !== null) {
            editor.focus()
            editor.setSelectionRange(nextCursor, nextCursor)
        }
    }

    async open (): Promise<void> {
        const [file] = await this.platform.startUpload({ multiple: false })
        if (file) {
            this.text = Buffer.from(await file.readAll()).toString('utf-8')
        }
    }

    async save (): Promise<void> {
        const data = Buffer.from(this.text, 'utf-8')
        const download = await this.platform.startDownload('scratchpad.txt', 0o600, data.length)
        if (download) {
            await download.write(data)
            download.close()
        }
    }
}
