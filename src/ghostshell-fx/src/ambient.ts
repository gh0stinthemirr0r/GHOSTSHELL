import { AmbientKind } from './presets'

/**
 * Procedural ambient backgrounds (F-205), drawn behind the terminal text on a 2D canvas
 * so they cost no WebGL context. All art is generated — no image assets or licensing.
 */
export function withAlpha (hex: string, alpha: number): string {
    const m = /^#?([0-9a-f]{6})/i.exec(hex)
    if (!m) {
        return hex
    }
    const n = parseInt(m[1], 16)
    return `rgba(${n >> 16 & 255}, ${n >> 8 & 255}, ${n & 255}, ${Math.max(0, Math.min(1, alpha))})`
}

export function hexToRgb01 (hex: string): [number, number, number] {
    const m = /^#?([0-9a-f]{6})/i.exec(hex)
    const n = m ? parseInt(m[1], 16) : 0x00f0ff
    return [(n >> 16 & 255) / 255, (n >> 8 & 255) / 255, (n & 255) / 255]
}

export class AmbientRenderer {
    private stars: { x: number, y: number, z: number }[] = []
    private columns: { y: number, speed: number, glyphs: string[] }[] = []
    private skyline: HTMLCanvasElement | null = null
    private windows: { x: number, y: number, on: boolean }[] = []
    private sizeKey = ''

    draw (ctx: CanvasRenderingContext2D, kind: AmbientKind, w: number, h: number, t: number, accents: string[], speed: number, dpr: number): void {
        ctx.clearRect(0, 0, w, h)
        const key = `${kind}:${w}x${h}`
        if (key !== this.sizeKey) {
            this.sizeKey = key
            this.stars = []
            this.columns = []
            this.skyline = null
        }
        switch (kind) {
            case 'spectral-mist': { this.mist(ctx, w, h, t * speed, accents); return }
            case 'grid-horizon': { this.gridHorizon(ctx, w, h, t * speed, accents, dpr, false); return }
            case 'vapor-grid': { this.gridHorizon(ctx, w, h, t * speed, accents, dpr, true); return }
            case 'starfield': { this.starfield(ctx, w, h, t * speed, accents, dpr); return }
            case 'glyph-rain': { this.glyphRain(ctx, w, h, t * speed, accents, dpr); return }
            case 'skyline': { this.drawSkyline(ctx, w, h, t * speed, accents, dpr); return }
            default:
        }
    }

    private mist (ctx: CanvasRenderingContext2D, w: number, h: number, t: number, accents: string[]) {
        ctx.globalCompositeOperation = 'lighter'
        const blobs = [
            [0.25 + 0.12 * Math.sin(t * 0.21), 0.30 + 0.10 * Math.cos(t * 0.17), 0.55, accents[1]],
            [0.75 + 0.10 * Math.cos(t * 0.19), 0.65 + 0.12 * Math.sin(t * 0.23), 0.6, accents[2]],
            [0.50 + 0.18 * Math.sin(t * 0.13), 0.85 + 0.06 * Math.sin(t * 0.29), 0.45, accents[0]],
        ] as [number, number, number, string][]
        for (const [x, y, r, color] of blobs) {
            const radius = r * Math.max(w, h)
            const g = ctx.createRadialGradient(x * w, y * h, 0, x * w, y * h, radius)
            g.addColorStop(0, withAlpha(color, 0.30))
            g.addColorStop(0.45, withAlpha(color, 0.10))
            g.addColorStop(1, withAlpha(color, 0))
            ctx.fillStyle = g
            ctx.fillRect(0, 0, w, h)
        }
        ctx.globalCompositeOperation = 'source-over'
    }

    private gridHorizon (ctx: CanvasRenderingContext2D, w: number, h: number, t: number, accents: string[], dpr: number, checker: boolean) {
        const horizon = h * 0.58
        // sky glow
        const sky = ctx.createLinearGradient(0, 0, 0, horizon)
        sky.addColorStop(0, withAlpha(accents[2], 0))
        sky.addColorStop(1, withAlpha(accents[checker ? 1 : 0], 0.22))
        ctx.fillStyle = sky
        ctx.fillRect(0, 0, w, horizon)

        // striped sun
        const sunR = Math.min(w, h) * 0.2
        const cx = w * 0.5
        const cy = horizon - sunR * 0.35
        const sun = ctx.createLinearGradient(0, cy - sunR, 0, cy + sunR)
        sun.addColorStop(0, withAlpha(checker ? '#fffb96' : '#ffb627', 0.55))
        sun.addColorStop(1, withAlpha(accents[0], 0.55))
        ctx.save()
        ctx.beginPath()
        ctx.rect(0, 0, w, horizon)
        ctx.clip()
        ctx.fillStyle = sun
        ctx.beginPath()
        ctx.arc(cx, cy, sunR, 0, Math.PI * 2)
        ctx.fill()
        ctx.globalCompositeOperation = 'destination-out'
        for (let i = 0; i < 7; i++) {
            const y = cy + sunR * (0.05 + i * 0.14)
            ctx.fillRect(cx - sunR, y, sunR * 2, Math.max(1, (1 + i * 0.6) * dpr))
        }
        ctx.restore()

        // perspective floor
        const floorH = h - horizon
        ctx.lineWidth = Math.max(1, dpr)
        if (checker) {
            const rows = 14
            const cols = 16
            const scroll = (t * 0.5) % 1
            for (let r = 0; r < rows; r++) {
                const z0 = (r + scroll) / rows
                const z1 = (r + 1 + scroll) / rows
                const y0 = horizon + floorH * Math.pow(z0, 2.2)
                const y1 = horizon + floorH * Math.pow(z1, 2.2)
                for (let c = -cols; c < cols; c++) {
                    if ((r + c) % 2 === 0) {
                        continue
                    }
                    const spread0 = 0.06 + z0 * 1.4
                    const spread1 = 0.06 + z1 * 1.4
                    ctx.fillStyle = withAlpha(c % 3 === 0 ? accents[1] : accents[0], 0.10 + z1 * 0.14)
                    ctx.beginPath()
                    ctx.moveTo(cx + (c / cols) * w * spread0, y0)
                    ctx.lineTo(cx + ((c + 1) / cols) * w * spread0, y0)
                    ctx.lineTo(cx + ((c + 1) / cols) * w * spread1, y1)
                    ctx.lineTo(cx + (c / cols) * w * spread1, y1)
                    ctx.fill()
                }
            }
        } else {
            ctx.strokeStyle = withAlpha(accents[0], 0.55)
            const scroll = (t * 0.6) % 1
            for (let i = 0; i < 18; i++) {
                const z = (i + scroll) / 18
                const y = horizon + floorH * Math.pow(z, 2.4)
                ctx.globalAlpha = 0.25 + 0.75 * z
                ctx.beginPath()
                ctx.moveTo(0, y)
                ctx.lineTo(w, y)
                ctx.stroke()
            }
            ctx.globalAlpha = 1
            ctx.strokeStyle = withAlpha(accents[2], 0.45)
            for (let i = -14; i <= 14; i++) {
                ctx.beginPath()
                ctx.moveTo(cx + i * w * 0.012, horizon)
                ctx.lineTo(cx + i * w * 0.16, h)
                ctx.stroke()
            }
        }
        // horizon line
        ctx.strokeStyle = withAlpha(accents[0], 0.8)
        ctx.lineWidth = 2 * dpr
        ctx.beginPath()
        ctx.moveTo(0, horizon)
        ctx.lineTo(w, horizon)
        ctx.stroke()
    }

    private starfield (ctx: CanvasRenderingContext2D, w: number, h: number, t: number, accents: string[], dpr: number) {
        if (!this.stars.length) {
            for (let i = 0; i < 220; i++) {
                this.stars.push({ x: Math.random() * 2 - 1, y: Math.random() * 2 - 1, z: Math.random() })
            }
        }
        const cx = w / 2
        const cy = h / 2
        for (const s of this.stars) {
            const z = ((s.z - t * 0.08) % 1 + 1) % 1
            const k = 1 / Math.max(0.04, z)
            const x = cx + s.x * k * w * 0.08
            const y = cy + s.y * k * h * 0.08
            if (x < 0 || y < 0 || x > w || y > h) {
                continue
            }
            const size = Math.max(1, (1 - z) * 2.6 * dpr)
            ctx.fillStyle = withAlpha(z < 0.3 ? accents[0] : '#ffffff', 0.35 + (1 - z) * 0.55)
            ctx.fillRect(x, y, size, size)
        }
    }

    private glyphRain (ctx: CanvasRenderingContext2D, w: number, h: number, t: number, accents: string[], dpr: number) {
        const size = 14 * dpr
        const count = Math.ceil(w / size)
        const glyphSet = 'ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉ0123456789ABCDEF<>/*+=#%░▒▓'
        if (this.columns.length !== count) {
            this.columns = Array.from({ length: count }, () => ({
                y: Math.random() * h,
                speed: 0.4 + Math.random() * 1.1,
                glyphs: Array.from({ length: 24 }, () => glyphSet[Math.floor(Math.random() * glyphSet.length)]),
            }))
        }
        ctx.font = `${size}px 'Cascadia Mono', Consolas, monospace`
        ctx.textBaseline = 'top'
        for (let i = 0; i < count; i++) {
            const col = this.columns[i]
            const head = (col.y + t * col.speed * h * 0.35) % (h + size * 24)
            for (let j = 0; j < 24; j++) {
                const y = head - j * size
                if (y < -size || y > h) {
                    continue
                }
                if (Math.random() < 0.02) {
                    col.glyphs[j] = glyphSet[Math.floor(Math.random() * glyphSet.length)]
                }
                ctx.fillStyle = j === 0 ? withAlpha('#ffffff', 0.75) : withAlpha(accents[j % 5 === 0 ? 1 : 0], 0.55 * (1 - j / 24))
                ctx.fillText(col.glyphs[j], i * size, y)
            }
        }
    }

    private drawSkyline (ctx: CanvasRenderingContext2D, w: number, h: number, t: number, accents: string[], dpr: number) {
        if (!this.skyline) {
            this.skyline = document.createElement('canvas')
            this.skyline.width = w
            this.skyline.height = h
            const s = this.skyline.getContext('2d')!
            this.windows = []
            let x = 0
            while (x < w) {
                const bw = (30 + Math.random() * 70) * dpr
                const bh = h * (0.18 + Math.random() * 0.42)
                s.fillStyle = 'rgba(4, 6, 12, 0.92)'
                s.fillRect(x, h - bh, bw - 2 * dpr, bh)
                s.fillStyle = withAlpha(accents[1], 0.35)
                s.fillRect(x, h - bh, bw - 2 * dpr, Math.max(1, dpr))
                for (let wy = h - bh + 8 * dpr; wy < h - 6 * dpr; wy += 10 * dpr) {
                    for (let wx = x + 5 * dpr; wx < x + bw - 8 * dpr; wx += 9 * dpr) {
                        if (Math.random() < 0.18) {
                            this.windows.push({ x: wx, y: wy, on: Math.random() < 0.7 })
                        }
                    }
                }
                x += bw
            }
        }
        const haze = ctx.createLinearGradient(0, h * 0.4, 0, h)
        haze.addColorStop(0, withAlpha(accents[2], 0))
        haze.addColorStop(1, withAlpha(accents[2], 0.22))
        ctx.fillStyle = haze
        ctx.fillRect(0, 0, w, h)
        ctx.drawImage(this.skyline, 0, 0)
        const flicker = Math.floor(t * 4)
        for (let i = 0; i < this.windows.length; i++) {
            const win = this.windows[i]
            const on = win.on !== ((i * 7919 + flicker) % 97 === 0)
            if (!on) {
                continue
            }
            ctx.fillStyle = withAlpha(i % 4 === 0 ? accents[0] : accents[1], 0.55)
            ctx.fillRect(win.x, win.y, 3 * dpr, 4 * dpr)
        }
    }
}

