import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { LineEditor } from '../src/engine/lineEditor.ts'

function editor (text: string, cursor = text.length): LineEditor {
    const e = new LineEditor()
    e.setBuffer(text, cursor, false)
    return e
}

describe('GhostLine line editor', () => {
    it('inserts, deletes and moves by characters and words', () => {
        const e = new LineEditor()
        e.insert('git commit')
        e.wordLeftMove()
        assert.equal(e.cursor, 4)
        e.wordLeftMove()
        assert.equal(e.cursor, 0)
        e.wordRightMove()
        assert.equal(e.cursor, 3)
        e.deleteBackward()
        assert.equal(e.buffer, 'gi commit')
        e.end()
        e.deleteBackward()
        assert.equal(e.buffer, 'gi commi')
    })

    it('kills and yanks with a merging kill ring', () => {
        const e = editor('echo one two three')
        e.killWordBackward()
        e.killWordBackward()
        assert.equal(e.buffer, 'echo one ')
        e.yank()
        assert.equal(e.buffer, 'echo one two three')
        e.home()
        e.killToEnd()
        assert.equal(e.buffer, '')
        e.yank()
        assert.equal(e.buffer, 'echo one two three')
    })

    it('yank-pop cycles older kills', () => {
        const e = editor('alpha beta')
        e.killShellWordBackward() // "beta"
        e.insert('x')
        e.home()
        e.killWordForward() // "alpha"
        e.end()
        e.yank()
        assert.equal(e.buffer, ' xalpha')
        e.yankPop()
        assert.equal(e.buffer, ' xbeta')
    })

    it('undo coalesces typing and redo restores', () => {
        const e = new LineEditor()
        for (const ch of 'hello') {
            e.insert(ch)
        }
        e.insert(' ')
        for (const ch of 'world') {
            e.insert(ch)
        }
        e.undo()
        assert.equal(e.buffer, 'hello ')
        e.undo()
        assert.equal(e.buffer, 'hello')
        e.undo()
        assert.equal(e.buffer, '')
        e.redo()
        assert.equal(e.buffer, 'hello')
    })

    it('selects with shift-motions and replaces the selection', () => {
        const e = editor('copy a.txt b.txt')
        e.wordLeftMove(true)
        assert.equal(e.selectedText, 'txt')
        e.wordLeftMove(true)
        assert.equal(e.selectedText, 'b.txt')
        e.wordLeftMove()
        assert.equal(e.hasSelection, false)
        e.wordRightMove()
        e.wordRightMove()
        e.wordLeftMove()
        e.right(true)
        e.insert('c')
        assert.equal(e.buffer, 'copy a.txt c.txt')
    })

    it('transposes characters and words', () => {
        const e = editor('ab')
        e.transposeChars()
        assert.equal(e.buffer, 'ba')
        const w = editor('one two', 7)
        w.transposeWords()
        assert.equal(w.buffer, 'two one')
    })

    it('changes word case from the cursor', () => {
        const e = editor('echo hello', 5)
        e.upcaseWord()
        assert.equal(e.buffer, 'echo HELLO')
        const c = editor('echo hELLO', 5)
        c.capitalizeWord()
        assert.equal(c.buffer, 'echo Hello')
    })

    it('navigates and kills within multi-line buffers', () => {
        const e = editor('dir\necho hi')
        assert.equal(e.lineUp(), true)
        assert.equal(e.cursor, 3)
        assert.equal(e.lineUp(), false)
        e.home()
        e.killToEnd()
        assert.equal(e.buffer, '\necho hi')
    })

    it('overwrite mode replaces characters', () => {
        const e = editor('abc', 0)
        e.overwrite = true
        e.insert('X')
        assert.equal(e.buffer, 'Xbc')
    })
})
