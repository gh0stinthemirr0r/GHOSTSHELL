import { CompletionItem, CompletionKind } from '../engine/completion'
import { SearchResult } from '../engine/history'

/** One rendered terminal cell of the edit line */
export interface Cell {
    ch: string
    /** CSS classes (token class, selection, suggestion) */
    cls: string
    /** 1, or 2 for wide characters */
    w: number
}

export interface MenuModel {
    items: CompletionItem[]
    selected: number
    /** typed prefix length to highlight in labels */
    prefix: string
    /** cell index (into `cells`) where the completed word starts */
    wordCell: number
    maxRows: number
    showDescriptions: boolean
}

export interface SearchModel {
    query: string
    results: SearchResult[]
    selected: number
}

export interface RenderModel {
    cols: number
    rows: number
    cellW: number
    cellH: number
    /** viewport position of the input start (xterm's real cursor) */
    anchorRow: number
    anchorCol: number
    cells: Cell[]
    /** caret position as an index into cells */
    caret: number
    caretStyle: 'block' | 'bar' | 'underline'
    caretBlink: boolean
    menu: MenuModel | null
    search: SearchModel | null
    /** right-aligned prompt segments for the row above the input (F-408) */
    chip: { segments: { text: string, cls: string }[], row: number } | null
    font: { family: string, size: number, weight: string | number, letterSpacing: number }
    colors: Record<string, string>
    hint: string | null
}

const KIND_TAG: Record<CompletionKind, string> = {
    dir: 'DIR', file: 'FILE', executable: 'EXE', builtin: 'CMD', alias: 'ALIAS', subcommand: 'SUB',
    flag: 'FLAG', envvar: 'VAR', branch: 'GIT', remote: 'REMOTE', host: 'HOST', script: 'RUN', value: 'VAL',
}

function esc (text: string): string {
    return text.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\'': '&#39;' })[c]!)
}

function highlightPrefix (label: string, prefix: string): string {
    const at = prefix ? label.toLowerCase().indexOf(prefix.toLowerCase()) : -1
    if (at < 0) {
        return esc(label)
    }
    return esc(label.slice(0, at)) + `<b>${esc(label.slice(at, at + prefix.length))}</b>` + esc(label.slice(at + prefix.length))
}

function highlightPositions (text: string, positions: number[]): string {
    const set = new Set(positions)
    let out = ''
    for (let i = 0; i < text.length; i++) {
        out += set.has(i) ? `<b>${esc(text[i])}</b>` : esc(text[i])
    }
    return out
}

/** Places cells on the terminal grid starting at the anchor, wrapping at `cols` */
export function layout (model: Pick<RenderModel, 'cells' | 'anchorRow' | 'anchorCol' | 'cols'>): { positions: { row: number, col: number }[], end: { row: number, col: number } } {
    const positions: { row: number, col: number }[] = []
    let row = model.anchorRow
    let col = model.anchorCol
    for (const cell of model.cells) {
        if (cell.ch === '\n') {
            positions.push({ row, col })
            row++
            col = 0
            continue
        }
        if (col + cell.w > model.cols) {
            row++
            col = 0
        }
        positions.push({ row, col })
        col += cell.w
    }
    if (col >= model.cols) {
        row++
        col = 0
    }
    return { positions, end: { row, col } }
}

/**
 * Renders the GhostLine edit line as a DOM layer over xterm's canvas (F-401-R03).
 * Nothing is written into the terminal buffer, so ConPTY's view of the screen stays
 * in sync with xterm's.
 */
export class OverlayView {
    readonly root: HTMLDivElement
    private lastHtml = ''
    private lastStyle = ''

    constructor (private screen: HTMLElement) {
        this.root = document.createElement('div')
        this.root.className = 'gl-overlay'
        this.root.setAttribute('aria-hidden', 'true')
        screen.appendChild(this.root)
    }

    hide (): void {
        if (this.root.style.display !== 'none') {
            this.root.style.display = 'none'
            // the next render must re-apply the style (and with it display:block)
            this.lastStyle = ''
        }
    }

    dispose (): void {
        this.root.remove()
    }

    render (m: RenderModel): void {
        if (this.root.parentElement !== this.screen) {
            this.screen.appendChild(this.root)
        }
        const { positions, end } = layout(m)
        // keep the edited line on screen: when it runs past the bottom, lift it up
        const lastRow = Math.max(end.row, ...positions.map(p => p.row))
        const shift = Math.max(0, lastRow - (m.rows - 1))
        const toPx = (row: number, col: number) => ({ top: (row - shift) * m.cellH, left: col * m.cellW })

        let html = ''
        // rows of cells
        let i = 0
        while (i < m.cells.length) {
            const start = positions[i]
            let rowHtml = ''
            while (i < m.cells.length && positions[i].row === start.row) {
                const cell = m.cells[i]
                if (cell.ch !== '\n') {
                    rowHtml += `<span class="gl-c ${cell.cls}" style="width:${cell.w * m.cellW}px">${esc(cell.ch)}</span>`
                }
                i++
            }
            const { top, left } = toPx(start.row, start.col)
            html += `<div class="gl-row${shift ? ' gl-solid' : ''}" style="top:${top}px;left:${left}px">${rowHtml}</div>`
        }

        // caret
        const caretPos = positions[m.caret] ?? end
        const caretCell = m.caret < m.cells.length ? m.cells[m.caret] : null
        const caretChar = caretCell && caretCell.ch !== '\n' && !caretCell.cls.includes('gl-suggest') ? caretCell.ch : ' '
        {
            const { top, left } = toPx(caretPos.row, caretPos.col)
            const w = (caretCell?.w ?? 1) * m.cellW
            html += `<div class="gl-caret gl-caret-${m.caretStyle}${m.caretBlink ? ' gl-blink' : ''}" style="top:${top}px;left:${left}px;width:${w}px">${m.caretStyle === 'block' ? esc(caretChar) : ''}</div>`
        }

        // status chip on the prompt row above the input
        if (m.chip && m.chip.row - shift >= 0) {
            const segs = m.chip.segments.map(s => `<span class="${s.cls}">${esc(s.text)}</span>`).join('<i></i>')
            html += `<div class="gl-chip" style="top:${(m.chip.row - shift) * m.cellH}px">${segs}</div>`
        }

        if (m.menu?.items.length) {
            html += this.menuHtml(m, positions, end, shift)
        }
        if (m.search) {
            html += this.searchHtml(m, shift)
        }
        if (m.hint) {
            const { top } = toPx(end.row + 1, 0)
            html += `<div class="gl-hint" style="top:${top}px;left:${m.anchorCol * m.cellW}px">${esc(m.hint)}</div>`
        }

        const style = [
            `font-family:${m.font.family}`,
            `font-size:${m.font.size}px`,
            `font-weight:${m.font.weight}`,
            `line-height:${m.cellH}px`,
            `--gl-cell-h:${m.cellH}px`,
            `--gl-cell-w:${m.cellW}px`,
            ...Object.entries(m.colors).map(([k, v]) => `--gl-${k}:${v}`),
        ].join(';') + ';display:block'
        if (style !== this.lastStyle) {
            this.root.setAttribute('style', style)
            this.lastStyle = style
        }
        if (html !== this.lastHtml) {
            this.root.innerHTML = html
            this.lastHtml = html
        }
    }

    private menuHtml (m: RenderModel, positions: { row: number, col: number }[], end: { row: number, col: number }, shift: number): string {
        const menu = m.menu!
        const rows = Math.min(menu.maxRows, menu.items.length)
        const first = Math.min(Math.max(0, menu.selected - Math.floor(rows / 2)), menu.items.length - rows)
        const visible = menu.items.slice(first, first + rows)
        const anchor = positions[menu.wordCell] ?? end
        const lineBottom = end.row - shift + 1
        const below = m.rows - lineBottom
        const height = rows + 1
        const top = below >= height || below >= lineBottom - 1 ? lineBottom * m.cellH + 2 : null
        const bottom = top === null ? (m.rows - (Math.min(...positions.map(p => p.row), end.row) - shift)) * m.cellH + 2 : null
        const left = Math.max(0, Math.min(anchor.col * m.cellW - 8, m.cols * m.cellW - 360))
        const items = visible.map((item, k) => {
            const index = first + k
            return `<div class="gl-item${index === menu.selected ? ' gl-selected' : ''}">`
                + `<span class="gl-kind gl-kind-${item.kind}">${KIND_TAG[item.kind]}</span>`
                + `<span class="gl-label">${highlightPrefix(item.label, menu.prefix)}</span>`
                + (menu.showDescriptions && item.description ? `<span class="gl-desc">${esc(item.description)}</span>` : '')
                + '</div>'
        }).join('')
        const position = top !== null ? `top:${top}px` : `bottom:${bottom}px`
        return `<div class="gl-menu" style="${position};left:${left}px">${items}`
            + `<div class="gl-menu-footer">${menu.selected + 1}/${menu.items.length} · Tab next · Enter accept · Esc close</div></div>`
    }

    private searchHtml (m: RenderModel, shift: number): string {
        const s = m.search!
        const rows = Math.min(10, Math.max(1, s.results.length))
        const anchorTop = (m.anchorRow - shift) * m.cellH
        const panelHeight = (rows + 2) * m.cellH
        const placeAbove = anchorTop - panelHeight - 4 >= 0
        const position = placeAbove ? `bottom:${m.rows * m.cellH - anchorTop + 4}px` : `top:${anchorTop + m.cellH + 4}px`
        const results = s.results.slice(0, 10).map((r, k) =>
            `<div class="gl-item${k === s.selected ? ' gl-selected' : ''}"><span class="gl-label">${highlightPositions(r.entry.command.replace(/\n/g, ' ⏎ '), r.positions)}</span>`
            + (r.entry.cwd ? `<span class="gl-desc">${esc(r.entry.cwd)}</span>` : '') + '</div>').join('')
        return `<div class="gl-search" style="${position}">`
            + `<div class="gl-search-head"><span class="gl-search-title">HISTORY</span><span class="gl-search-query">${esc(s.query)}<i class="gl-search-caret"></i></span><span class="gl-search-count">${s.results.length ? `${Math.min(s.selected + 1, s.results.length)}/${s.results.length}` : 'no match'}</span></div>`
            + results
            + '<div class="gl-menu-footer">Enter accept · Ctrl+R next · Esc cancel</div></div>'
    }
}
