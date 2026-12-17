import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { MarkBuffer, markAction, move, selectionRange, wordAt } from '../src/selection/markModel.ts'

const lines = [
    'CONTAINER ID   IMAGE          STATUS',
    '3f2a9c1e0b7d   nginx:1.27     Up 2 hours',
    '',
    '9c0d1e2f3a4b   postgres:16    Exited (1)',
    '',
]
const buf: MarkBuffer = { rows: lines.length, cols: 40, viewportRows: 2, line: r => lines[r].padEnd(40) }
const sep = ' ()[]{}\'"'

describe('mark mode (F-711)', () => {
    it('maps keys to actions', () => {
        assert.deepEqual(markAction({ key: 'ArrowRight' }), { type: 'move', motion: 'right', extend: false })
        assert.deepEqual(markAction({ key: 'ArrowRight', shiftKey: true }), { type: 'move', motion: 'right', extend: true })
        assert.deepEqual(markAction({ key: 'ArrowLeft', ctrlKey: true, shiftKey: true }), { type: 'move', motion: 'wordPrev', extend: true })
        assert.deepEqual(markAction({ key: 'End', ctrlKey: true }), { type: 'move', motion: 'bottom', extend: false })
        assert.deepEqual(markAction({ key: 'j' }), { type: 'move', motion: 'down', extend: false })
        assert.deepEqual(markAction({ key: 'G', shiftKey: true }), { type: 'move', motion: 'bottom', extend: false })
        assert.deepEqual(markAction({ key: 'Enter' }), { type: 'copy' })
        assert.deepEqual(markAction({ key: 'c', ctrlKey: true }), { type: 'copy' })
        assert.deepEqual(markAction({ key: 'Escape' }), { type: 'exit' })
        assert.deepEqual(markAction({ key: 'v' }), { type: 'toggleAnchor' })
        assert.equal(markAction({ key: 'Tab', ctrlKey: true }), null, 'app shortcuts pass through')
        assert.equal(markAction({ key: 'x' }), null)
    })

    it('moves by characters, words, lines and pages', () => {
        const p = { row: 1, col: 0 }
        assert.deepEqual(move(buf, p, 'left'), { row: 1, col: 0 })
        assert.deepEqual(move(buf, p, 'wordNext', sep), { row: 1, col: 15 })
        assert.deepEqual(move(buf, { row: 1, col: 15 }, 'wordNext', sep), { row: 1, col: 30 })
        assert.deepEqual(move(buf, { row: 1, col: 18 }, 'wordPrev', sep), { row: 1, col: 15 })
        assert.deepEqual(move(buf, { row: 1, col: 15 }, 'wordPrev', sep), { row: 1, col: 0 })
        assert.deepEqual(move(buf, { row: 1, col: 39 }, 'wordNext', sep), { row: 3, col: 0 }, 'words continue on the next line with text')
        assert.deepEqual(move(buf, p, 'lineEnd'), { row: 1, col: 39 })
        assert.deepEqual(move(buf, { row: 0, col: 0 }, 'lineEnd'), { row: 0, col: 35 })
        assert.deepEqual(move(buf, p, 'pageDown'), { row: 3, col: 0 })
        assert.deepEqual(move(buf, p, 'bottom'), { row: 3, col: 0 }, 'the last line with text')
        assert.deepEqual(move(buf, p, 'top'), { row: 0, col: 0 })
    })

    it('expands to words and builds selections in either direction', () => {
        assert.deepEqual(wordAt(buf, { row: 1, col: 20 }, sep), { start: { row: 1, col: 15 }, end: { row: 1, col: 24 } })
        assert.equal(wordAt(buf, { row: 1, col: 13 }, sep), null)
        assert.deepEqual(selectionRange({ row: 1, col: 15 }, { row: 1, col: 24 }, 40), { col: 15, row: 1, length: 10 })
        assert.deepEqual(selectionRange({ row: 3, col: 2 }, { row: 1, col: 38 }, 40), { col: 38, row: 1, length: 45 })
    })
})
