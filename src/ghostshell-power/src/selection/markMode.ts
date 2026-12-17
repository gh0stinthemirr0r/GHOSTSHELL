import { MarkBuffer, Pos, markAction, move, selectionRange, wordAt } from './markModel'

/**
 * Keyboard selection (F-711): a cursor that moves through the scrollback without the mouse.
 * While active it takes the keys it understands before the terminal sees them; shortcuts with
 * Ctrl, Alt or Cmd that it does not use still reach the app.
 */
export class MarkMode {
    active = false
    private cursor: Pos = { row: 0, col: 0 }
    private anchor: Pos|null = null
    private sticky = false
    private badge: HTMLElement|null = null
    private listener = (e: KeyboardEvent) => this.onKey(e)

    constructor (
        // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
        private xterm: any,
        private host: HTMLElement,
        private copy: (text: string) => void,
        private separators: () => string,
    ) { }

    toggle (): void {
        if (this.active) {
            this.exit()
        } else {
            this.enter()
        }
    }

    enter (): void {
        const b = this.xterm.buffer.active
        this.cursor = { row: b.baseY + b.cursorY, col: Math.min(b.cursorX, this.xterm.cols - 1) }
        this.anchor = null
        this.sticky = false
        this.active = true
        this.host.addEventListener('keydown', this.listener, true)
        this.badge = document.createElement('div')
        this.badge.className = 'gs-mark-badge'
        this.badge.textContent = 'MARK · arrows or hjkl move · Shift or v selects · e word · Enter copies · Esc leaves'
        this.host.appendChild(this.badge)
        this.xterm.focus()
        this.render()
    }

    exit (): void {
        if (!this.active) {
            return
        }
        this.active = false
        this.host.removeEventListener('keydown', this.listener, true)
        this.badge?.remove()
        this.badge = null
        this.xterm.clearSelection()
        this.xterm.scrollToBottom()
    }

    private buffer (): MarkBuffer {
        const b = this.xterm.buffer.active
        return {
            rows: b.length,
            cols: this.xterm.cols,
            viewportRows: this.xterm.rows,
            line: (row: number) => b.getLine(row)?.translateToString(false) ?? '',
        }
    }

    private onKey (e: KeyboardEvent): void {
        if (['Shift', 'Control', 'Alt', 'Meta'].includes(e.key)) {
            return
        }
        const action = markAction(e)
        if (!action) {
            if (!(e.ctrlKey || e.altKey || e.metaKey)) {
                // plain keys do not reach the shell while marking
                e.preventDefault()
                e.stopPropagation()
            }
            return
        }
        e.preventDefault()
        e.stopPropagation()
        const buf = this.buffer()
        const separators = this.separators()
        switch (action.type) {
            case 'exit':
                this.exit()
                return
            case 'copy': {
                const text = this.anchor ? this.xterm.getSelection() : buf.line(this.cursor.row).trimEnd()
                if (text) {
                    this.copy(text)
                }
                this.exit()
                return
            }
            case 'selectAll':
                this.anchor = { row: 0, col: 0 }
                this.cursor = move(buf, this.cursor, 'bottom')
                this.cursor = move(buf, this.cursor, 'lineEnd')
                this.sticky = true
                break
            case 'toggleAnchor':
                this.sticky = !this.sticky
                this.anchor = this.sticky ? { ...this.cursor } : null
                break
            case 'swap':
                if (this.anchor) {
                    [this.anchor, this.cursor] = [this.cursor, this.anchor]
                }
                break
            case 'expandWord': {
                const word = wordAt(buf, this.cursor, separators)
                if (word) {
                    this.anchor = word.start
                    this.cursor = word.end
                    this.sticky = true
                }
                break
            }
            case 'move':
                if (action.extend && !this.anchor) {
                    this.anchor = { ...this.cursor }
                } else if (!action.extend && !this.sticky) {
                    this.anchor = null
                }
                this.cursor = move(buf, this.cursor, action.motion, separators)
                break
        }
        this.render()
    }

    private render (): void {
        const range = selectionRange(this.anchor ?? this.cursor, this.cursor, this.xterm.cols)
        this.xterm.select(range.col, range.row, range.length)
        const b = this.xterm.buffer.active
        if (this.cursor.row < b.viewportY) {
            this.xterm.scrollToLine(this.cursor.row)
        } else if (this.cursor.row >= b.viewportY + this.xterm.rows) {
            this.xterm.scrollToLine(this.cursor.row - this.xterm.rows + 1)
        }
    }

    dispose (): void {
        this.exit()
    }
}
