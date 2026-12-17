import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { THEME_PACKS, PACK_CATEGORIES, AESTHETIC_NAMES, findPack } from '../src/packs.ts'
import { isLightScheme, luminance } from '../src/catalog.ts'

const contrast = (a: string, b: string) => {
    const [x, y] = [luminance(a.slice(0, 7)), luminance(b.slice(0, 7))].sort((p, q) => q - p)
    return (x + 0.05) / (y + 0.05)
}
const schemesOf = (p: typeof THEME_PACKS[number]) => [...new Set([p.dark, p.light].filter(s => !!s))]

describe('theme catalog (F-202)', () => {
    it('has many packs with unique ids and palette names', () => {
        assert.ok(THEME_PACKS.length >= 60, `${THEME_PACKS.length} packs`)
        assert.equal(new Set(THEME_PACKS.map(p => p.id)).size, THEME_PACKS.length)
        const names = THEME_PACKS.flatMap(schemesOf).map(s => s!.name)
        assert.equal(new Set(names).size, names.length, 'scheme names are unique')
        assert.equal(findPack('nope').id, 'spectral')
        for (const p of THEME_PACKS) {
            assert.ok(AESTHETIC_NAMES[p.aesthetic], p.id)
        }
    })

    it('emphasizes cyberpunk, synthwave and vaporwave', () => {
        const count = (a: string) => THEME_PACKS.filter(p => p.aesthetic === a).length
        assert.ok(count('cyberpunk') >= 8 && count('synthwave') >= 7 && count('vaporwave') >= 6)
        for (const id of ['business', 'high-contrast', 'popular', 'retro', 'dark', 'light']) {
            const category = PACK_CATEGORIES.find(c => c.id === id)!
            assert.ok(THEME_PACKS.filter(category.matches).length >= 2, id)
        }
    })

    it('uses valid colors and readable text', () => {
        const hex = /^#[0-9a-f]{6}([0-9a-f]{2})?$/i
        for (const p of THEME_PACKS) {
            for (const s of schemesOf(p)) {
                assert.equal(s!.colors.length, 16, s!.name)
                for (const c of [s!.background, s!.foreground, s!.cursor, s!.selection, ...s!.colors, ...p.accents, ...p.gradient]) {
                    assert.match(c, hex, `${s!.name}: ${c}`)
                }
                // ports keep their authors' palettes (Solarized Light sits just above 4:1)
                const min = p.credit ? 4 : 4.5
                assert.ok(contrast(s!.foreground, s!.background) >= min, `${s!.name} text contrast ${contrast(s!.foreground, s!.background).toFixed(2)}`)
            }
        }
    })

    it('keeps original palettes legible and high contrast truly high', () => {
        for (const p of THEME_PACKS.filter(x => !x.credit && x.id !== 'daylight-glitch')) {
            const s = p.dark
            for (const i of [1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14]) {
                const ratio = contrast(s.colors[i], s.background)
                assert.ok(ratio >= (p.aesthetic === 'high-contrast' ? 4.5 : 3), `${p.id} color ${i} ${s.colors[i]}: ${ratio.toFixed(2)}`)
            }
        }
        for (const p of THEME_PACKS.filter(x => x.aesthetic === 'high-contrast')) {
            assert.ok(contrast(p.dark.foreground, p.dark.background) >= 15, p.id)
        }
    })

    it('pairs dark and light variants and keeps single-mode packs stable', () => {
        for (const id of ['solarized', 'gruvbox', 'one-dark', 'github-dark', 'tokyo-night', 'catppuccin-mocha', 'rose-pine', 'ayu-dark', 'default-dark']) {
            const p = findPack(id)
            assert.ok(!isLightScheme(p.dark) && isLightScheme(p.light!), `${id} follows the system theme`)
        }
        for (const id of ['solarized-light', 'github-light', 'paper', 'high-contrast-light', 'pastel-daydream']) {
            const p = findPack(id)
            assert.ok(isLightScheme(p.dark) && p.light === p.dark, `${id} is light in both modes`)
        }
        assert.equal(findPack('dracula').light, findPack('dracula').dark, 'dark-only ports stay dark')
    })

    it('gives every pack the neon edge and keeps editor, business and high-contrast packs calm', () => {
        for (const p of THEME_PACKS) {
            const calm = ['standard', 'business', 'high-contrast', 'popular'].includes(p.aesthetic) || p.aesthetic === 'light' && !!p.credit
            assert.equal(!!p.calm, calm, p.id)
            assert.equal(p.frameStyle, 'neon', `${p.id} frame`)
            assert.ok(p.accents.every(a => a.length === 7), `${p.id} accents feed the neon edge`)
            if (p.credit) {
                assert.match(p.credit, /\(MIT\)$/)
            }
        }
    })
})
