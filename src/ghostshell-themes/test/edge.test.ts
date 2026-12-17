import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { contrastRatio, edgeContrastTarget, edgeCycle, edgeKeyframes, hexToOklch, mixOklch, oklchToHex, tuneForBackground } from '../src/edge.ts'
import { DAYLIGHT_GLITCH, THEME_PACKS } from '../src/packs.ts'

const hueGap = (a: number, b: number) => Math.abs(((a - b + 540) % 360) - 180)

describe('neon edge colors', () => {
    it('converts to and from OKLCH', () => {
        for (const hex of ['#00f0ff', '#8b5cf6', '#ff2bd6', '#000000', '#ffffff', '#808080', '#39ff14', '#fdf6e3']) {
            assert.equal(oklchToHex(hexToOklch(hex)), hex)
        }
        const white = hexToOklch('#ffffff')
        assert.ok(Math.abs(white.l - 1) < 1e-3 && white.c < 1e-3)
        // far more chroma than sRGB can show: the hue and lightness stay, the chroma is cut to fit
        const wild = hexToOklch(oklchToHex({ l: 0.7, c: 0.5, h: 150 }))
        assert.ok(Math.abs(wild.l - 0.7) < 0.01 && hueGap(wild.h, 150) < 2 && wild.c < 0.5)
    })

    it('tunes accents to the background without changing their hue', () => {
        // a dim violet on near-black is lifted to neon brightness
        const lifted = tuneForBackground('#3b2a6b', '#05060a')
        assert.ok(contrastRatio(lifted, '#05060a') >= 4.5)
        assert.ok(hexToOklch(lifted).l > hexToOklch('#3b2a6b').l)
        assert.ok(hueGap(hexToOklch(lifted).h, hexToOklch('#3b2a6b').h) < 6)
        // a light cyan on white is deepened until it stands out
        const deepened = tuneForBackground('#7ff3ff', '#ffffff')
        assert.ok(contrastRatio(deepened, '#ffffff') >= 3)
        assert.ok(hexToOklch(deepened).l < hexToOklch('#7ff3ff').l)
        assert.ok(hueGap(hexToOklch(deepened).h, hexToOklch('#7ff3ff').h) < 6)
        // already fine: left alone
        assert.equal(tuneForBackground('#00f0ff', '#05060a'), '#00f0ff')
        assert.equal(edgeContrastTarget('#05060a'), 4.5)
        assert.equal(edgeContrastTarget('#fdf6e3'), 3)
    })

    it('drifts the short way round the hue wheel and never through grey', () => {
        assert.ok(hueGap(mixOklch({ l: 0.5, c: 0.1, h: 350 }, { l: 0.5, c: 0.1, h: 10 }, 0.5).h, 0) < 1e-9)
        assert.equal(mixOklch({ l: 0.5, c: 0, h: 0 }, { l: 0.7, c: 0.15, h: 250 }, 0.5).h, 250, 'grey borrows the hue')
        // neon green to violet: straight through sRGB this passes a dull grey-green
        const stops = edgeCycle(['#39ff14', '#b04bff', '#00f0ff'], '#05060a', 8)
        assert.ok(stops.slice(0, 8).every(s => hexToOklch(s).c > 0.1), stops.slice(0, 8).join(' '))
    })

    it('keeps every stop of every pack visible on its backgrounds', () => {
        for (const p of THEME_PACKS) {
            for (const scheme of [p.dark, p.light ?? DAYLIGHT_GLITCH]) {
                const stops = edgeCycle(p.accents, scheme.background)
                assert.equal(stops.length, 24)
                const target = edgeContrastTarget(scheme.background)
                for (const s of stops) {
                    assert.match(s, /^#[0-9a-f]{6}$/)
                    assert.ok(contrastRatio(s, scheme.background) >= target, `${p.id}: ${s} on ${scheme.background}`)
                }
            }
        }
    })

    it('writes the keyframes', () => {
        assert.equal(edgeKeyframes('gs-edge-cycle', ['#111111', '#222222', '#333333']),
            '@keyframes gs-edge-cycle { 0% { --gs-edge-color: #111111; } 33.333% { --gs-edge-color: #222222; } 66.667% { --gs-edge-color: #333333; } 100% { --gs-edge-color: #111111; } }')
    })
})
