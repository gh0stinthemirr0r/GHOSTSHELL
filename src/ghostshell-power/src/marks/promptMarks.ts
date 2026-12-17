interface PromptMark {
    marker: any
    decoration: any | null
    element: HTMLElement | null
    exitCode: number | null
}

const MAX_MARKS = 3000

/**
 * Command marks (F-701): every prompt (OSC 133;A) gets a marker with a neon gutter
 * tick and an overview-ruler stripe; the finishing mark (OSC 133;D;<code>) colors the
 * previous command's tick by its exit code. Enables jumping between prompts.
 */
export class PromptMarks {
    private marks: PromptMark[] = []
    private disposables: { dispose: () => void }[] = []

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    constructor (private xterm: any, private gutter: () => boolean) {
        this.disposables.push(xterm.parser.registerOscHandler(133, (data: string) => {
            this.onMark(data)
            return false
        }))
    }

    private accent (): string {
        const c = this.xterm.options.theme?.cyan
        return /^#[0-9a-f]{6}/i.test(c ?? '') ? c.slice(0, 7) : '#00f0ff'
    }

    private onMark (data: string): void {
        const [kind, code] = data.split(';') as [string, string | undefined]
        if (kind === 'D') {
            const last = this.marks.length ? this.marks[this.marks.length - 1] : null
            if (last && last.exitCode === null && code !== undefined && /^-?\d+$/.test(code)) {
                last.exitCode = parseInt(code)
                this.paint(last)
            }
            return
        }
        if (kind !== 'A' || this.xterm.buffer.active.type !== 'normal') {
            return
        }
        const marker = this.xterm.registerMarker(0)
        if (!marker) {
            return
        }
        const mark: PromptMark = { marker, decoration: null, element: null, exitCode: null }
        if (this.gutter()) {
            const decoration = this.xterm.registerDecoration({
                marker,
                x: 0,
                width: 1,
                layer: 'top',
                overviewRulerOptions: { color: this.accent(), position: 'left' },
            })
            if (decoration) {
                mark.decoration = decoration
                decoration.onRender((el: HTMLElement) => {
                    mark.element = el
                    this.paint(mark)
                })
            }
        }
        marker.onDispose(() => {
            this.marks = this.marks.filter(m => m !== mark)
        })
        this.marks.push(mark)
        while (this.marks.length > MAX_MARKS) {
            const old = this.marks.shift()!
            old.decoration?.dispose()
            old.marker.dispose()
        }
    }

    private paint (mark: PromptMark): void {
        const el = mark.element
        if (!el) {
            return
        }
        el.classList.add('gs-mark')
        el.classList.toggle('gs-mark-error', mark.exitCode !== null && mark.exitCode !== 0)
        el.classList.toggle('gs-mark-ok', mark.exitCode === 0)
    }

    get count (): number {
        return this.marks.length
    }

    /** Scroll so the previous prompt above the viewport top is at the top */
    previous (): boolean {
        const top = this.xterm.buffer.active.viewportY
        for (let i = this.marks.length - 1; i >= 0; i--) {
            const line = this.marks[i].marker.line
            if (line >= 0 && line < top) {
                this.xterm.scrollToLine(line)
                return true
            }
        }
        this.xterm.scrollToTop()
        return false
    }

    next (): boolean {
        const top = this.xterm.buffer.active.viewportY
        for (const mark of this.marks) {
            const line = mark.marker.line
            if (line > top) {
                this.xterm.scrollToLine(line)
                return true
            }
        }
        this.xterm.scrollToBottom()
        return false
    }

    dispose (): void {
        for (const m of this.marks) {
            m.decoration?.dispose()
            m.marker.dispose()
        }
        this.marks = []
        for (const d of this.disposables) {
            d.dispose()
        }
    }
}
