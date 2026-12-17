import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseInput, looksLikeMultilinePaste } from '../src/engine/keys.ts'

describe('GhostLine input parser', () => {
    it('groups printable text and splits control keys', () => {
        assert.deepEqual(parseInput('dir\r'), [
            { type: 'text', text: 'dir' },
            { type: 'key', name: 'enter', ctrl: false, alt: false, shift: false },
        ])
    })

    it('decodes arrows, modifiers, tilde keys and SS3', () => {
        const [left, ctrlLeft, del, ctrlDel, home, f3] = parseInput('\x1b[D\x1b[1;5D\x1b[3~\x1b[3;5~\x1bOH\x1bOR')
        assert.deepEqual(left, { type: 'key', name: 'left', ctrl: false, alt: false, shift: false })
        assert.deepEqual(ctrlLeft, { type: 'key', name: 'left', ctrl: true, alt: false, shift: false })
        assert.equal(del.type === 'key' && del.name, 'delete')
        assert.equal(ctrlDel.type === 'key' && ctrlDel.ctrl, true)
        assert.equal(home.type === 'key' && home.name, 'home')
        assert.equal(f3.type === 'key' && f3.name, 'f3')
    })

    it('treats cursor position reports and focus events as passthrough', () => {
        assert.deepEqual(parseInput('\x1b[9;5R'), [{ type: 'passthrough', data: '\x1b[9;5R' }])
        assert.deepEqual(parseInput('\x1b[I'), [{ type: 'passthrough', data: '\x1b[I' }])
        assert.deepEqual(parseInput('\x1b[<0;10;5M'), [{ type: 'passthrough', data: '\x1b[<0;10;5M' }])
    })

    it('decodes Ctrl and Alt combinations', () => {
        assert.deepEqual(parseInput('\x12'), [{ type: 'ctrl', char: 'r' }])
        assert.deepEqual(parseInput('\x1bf'), [{ type: 'alt', char: 'f' }])
        assert.deepEqual(parseInput('\x1b.'), [{ type: 'alt', char: '.' }])
        assert.deepEqual(parseInput('\x1f'), [{ type: 'ctrl', char: '_' }])
        const [altBackspace] = parseInput('\x1b\x7f')
        assert.equal(altBackspace.type === 'key' && altBackspace.alt && altBackspace.name, 'backspace')
    })

    it('distinguishes Escape, Shift+Tab and Backspace', () => {
        assert.deepEqual(parseInput('\x1b'), [{ type: 'key', name: 'escape', ctrl: false, alt: false, shift: false }])
        const [backtab] = parseInput('\x1b[Z')
        assert.equal(backtab.type === 'key' && backtab.name === 'tab' && backtab.shift, true)
        const [bs, ctrlBs] = parseInput('\x7f\b')
        assert.equal(bs.type === 'key' && !bs.ctrl && bs.name, 'backspace')
        assert.equal(ctrlBs.type === 'key' && ctrlBs.ctrl && ctrlBs.name, 'backspace')
    })

    it('keeps surrogate pairs together', () => {
        assert.deepEqual(parseInput('a👻b'), [{ type: 'text', text: 'a👻b' }])
    })

    it('recognises multi-line pastes but not a single Enter', () => {
        assert.equal(looksLikeMultilinePaste('dir\recho hi\r'), true)
        assert.equal(looksLikeMultilinePaste('dir\r'), false)
        assert.equal(looksLikeMultilinePaste('\r'), false)
    })
})
