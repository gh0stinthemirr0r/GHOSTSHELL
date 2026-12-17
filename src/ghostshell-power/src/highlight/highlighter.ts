import { compileRules, CompiledRule, findMatches, HighlightRule, RuleColor } from './rules'

interface LineEntry {
    marker: any
    decorations: any[]
}

const MAX_ENTRIES = 4000
const MAX_LINES_PER_PASS = 400
const NOTIFY_INTERVAL_MS = 10000

/** Map string indices of a buffer line to cell columns (wide characters take two) */
function columnMap (line: any, cols: number): number[] {
    const map: number[] = []
    const cell = line.getCell(0)
    let index = 0
    for (let x = 0; x < cols; x++) {
        const c = line.getCell(x, cell)
        if (!c) {
            break
        }
        const width = c.getWidth()
        if (width === 0) {
            continue // trailing half of a wide character
        }
        const chars = c.getChars() || ' '
        for (let k = chars.length; k > 0; k--) {
            map[index++] = x
        }
    }
    map[index] = map.length ? (map[index - 1] ?? 0) + 1 : 0
    return map
}

/**
 * Colors keywords in terminal output with xterm decorations (F-504). Decorations
 * recolor cells in the WebGL renderer, so GhostFX post-processing sees them too.
 */
export class KeywordHighlighter {
    private compiled: CompiledRule[] = []
    private entries: LineEntry[] = []
    private scanFrom = 0
    private scheduled = false
    private lastNotify = 0
    private disposables: { dispose: () => void }[] = []

    constructor (
        // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
        private xterm: any,
        private isFocused: () => boolean,
        private notify: (rule: HighlightRule, text: string) => void,
    ) {
        this.disposables.push(xterm.onWriteParsed(() => this.schedule()))
    }

    setRules (rules: HighlightRule[] | null): void {
        this.compiled = rules ? compileRules(rules) : []
        this.clear()
        // re-highlight what is on screen and a little above
        const buf = this.xterm.buffer.active
        this.scanFrom = Math.max(0, buf.viewportY - 200)
        this.schedule()
    }

    private color (color: RuleColor): string {
        const t = this.xterm.options.theme ?? {}
        const map: Record<string, string | undefined> = {
            danger: t.red, warning: t.yellow, success: t.green, accent: t.cyan, info: t.blue, muted: t.brightBlack,
        }
        const value = map[color] ?? color
        return /^#[0-9a-f]{6}$/i.test(value) ? value : /^#[0-9a-f]{8}$/i.test(value) ? value.slice(0, 7) : '#ff3b6b'
    }

    private schedule (): void {
        if (this.scheduled || !this.compiled.length) {
            return
        }
        this.scheduled = true
        requestAnimationFrame(() => {
            this.scheduled = false
            this.scan()
        })
    }

    private scan (): void {
        const buf = this.xterm.buffer.active
        if (buf.type !== 'normal' || !this.compiled.length) {
            return
        }
        const cursorAbs = buf.baseY + buf.cursorY
        const last = buf.length - 1
        let from = Math.min(this.scanFrom, cursorAbs)
        from = Math.max(from, last - MAX_LINES_PER_PASS)
        const fresh = this.scanFrom
        for (let y = from; y <= last; y++) {
            this.scanLine(buf, y, cursorAbs, y >= fresh)
        }
        // the cursor line may still change: rescan from there next time
        this.scanFrom = cursorAbs
        this.trim()
    }

    private disposeLine (y: number): void {
        for (let i = this.entries.length - 1; i >= 0; i--) {
            const entry = this.entries[i]
            if (entry.marker.isDisposed) {
                this.entries.splice(i, 1)
                continue
            }
            if (entry.marker.line === y) {
                for (const d of entry.decorations) {
                    d.dispose()
                }
                entry.marker.dispose()
                this.entries.splice(i, 1)
            } else if (entry.marker.line < y - 2) {
                break
            }
        }
    }

    private scanLine (buf: any, y: number, cursorAbs: number, isNew: boolean): void {
        const line = buf.getLine(y)
        if (!line) {
            return
        }
        this.disposeLine(y)
        const text: string = line.translateToString(true)
        if (!text.trim()) {
            return
        }
        const matches = findMatches(text, this.compiled)
        if (!matches.length) {
            return
        }
        const marker = this.xterm.registerMarker(y - cursorAbs)
        if (!marker) {
            return
        }
        const cols = columnMap(line, this.xterm.cols)
        const decorations: any[] = []
        for (const m of matches) {
            const x = cols[m.start] ?? m.start
            const end = cols[m.end] ?? (cols[m.end - 1] ?? m.end - 1) + 1
            const color = this.color(m.rule.color)
            const deco = this.xterm.registerDecoration({
                marker,
                x,
                width: Math.max(1, end - x),
                foregroundColor: color,
                backgroundColor: m.rule.background ? color : undefined,
                layer: 'top',
                overviewRulerOptions: m.rule.color === 'danger' ? { color, position: 'right' } : undefined,
            })
            if (deco) {
                decorations.push(deco)
            }
            if (isNew && m.rule.notify && !this.isFocused() && Date.now() - this.lastNotify > NOTIFY_INTERVAL_MS) {
                this.lastNotify = Date.now()
                this.notify(m.rule, text.trim())
            }
        }
        this.entries.push({ marker, decorations })
    }

    private trim (): void {
        while (this.entries.length > MAX_ENTRIES) {
            const entry = this.entries.shift()!
            for (const d of entry.decorations) {
                d.dispose()
            }
            entry.marker.dispose()
        }
    }

    clear (): void {
        for (const entry of this.entries) {
            for (const d of entry.decorations) {
                d.dispose()
            }
            entry.marker.dispose()
        }
        this.entries = []
    }

    dispose (): void {
        this.clear()
        for (const d of this.disposables) {
            d.dispose()
        }
    }
}
