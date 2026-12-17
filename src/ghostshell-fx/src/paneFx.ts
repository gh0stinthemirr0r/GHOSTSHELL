import { Subscription } from 'rxjs'
import { ConfigService, NotificationsService } from 'ghostshell-core'
import { BaseTerminalTabComponent, BaseSession } from 'ghostshell-terminal'
import { FxService, FxTickable } from './fx.service'
import { FxPreset, NO_FX } from './presets'
import { AmbientRenderer, hexToRgb01 } from './ambient'
import { PanePostResources, PostFxParams } from './postfx.renderer'

/** Photosensitivity limits (F-211): never more than ~2 Hz for pulses, 0.5 Hz for glitches */
const BELL_MIN_INTERVAL_MS = 500
const GLITCH_MIN_INTERVAL_MS = 2000

/**
 * GhostFX controller for one terminal pane: ambient layer, post-processing overlay,
 * and event-reactive effects (F-203, F-205, F-207, F-208).
 */
export class PaneFx implements FxTickable {
    private host: HTMLElement | null = null
    private layer: HTMLDivElement | null = null
    private ambientCanvas: HTMLCanvasElement | null = null
    private ambientCtx: CanvasRenderingContext2D | null = null
    private ambient = new AmbientRenderer()
    private postCanvas: HTMLCanvasElement | null = null
    private postCtx: CanvasRenderingContext2D | null = null
    private source: HTMLCanvasElement | null = null
    private res = new PanePostResources()
    private preset: FxPreset = NO_FX
    private visible = true
    private focused = false
    private observer: IntersectionObserver | null = null
    private subs: Subscription[] = []
    private sessionSubs: Subscription[] = []
    private xtermRenderDisposable: { dispose: () => void } | null = null
    private lastBell = 0
    private lastGlitch = 0
    private pulseUntil = 0
    private commandStartedAt: number | null = null
    private awaitingEnter = false
    private lastAmbientSize = ''
    private disposed = false

    constructor (
        private terminal: BaseTerminalTabComponent<any>,
        private fx: FxService,
        private config: ConfigService,
        private notifications: NotificationsService,
    ) { }

    attach (): void {
        this.subs.push(this.terminal.frontendReady$.subscribe(() => this.setup()))
        if (this.terminal.frontend && this.terminal.content?.nativeElement?.querySelector('.xterm')) {
            this.setup()
        }
    }

    private setup (): void {
        if (this.disposed || this.host) {
            return
        }
        const host = this.terminal.content?.nativeElement as HTMLElement | undefined
        if (!host) {
            return
        }
        this.host = host
        host.classList.add('gs-fx-host')

        this.ambientCanvas = document.createElement('canvas')
        this.ambientCanvas.className = 'gs-fx-ambient'
        host.insertBefore(this.ambientCanvas, host.firstChild)
        this.ambientCtx = this.ambientCanvas.getContext('2d')

        this.layer = document.createElement('div')
        this.layer.className = 'gs-fx-layer'
        host.appendChild(this.layer)

        this.observer = new IntersectionObserver(entries => {
            this.visible = entries.some(e => e.isIntersecting)
            if (this.visible) {
                this.fx.wake()
            }
        })
        this.observer.observe(host)

        const xterm = (this.terminal.frontend as any)?.xterm
        if (xterm?.onRender) {
            this.xtermRenderDisposable = xterm.onRender(() => this.onXtermRender())
        }

        this.subs.push(this.fx.preset$.subscribe(p => this.applyPreset(p)))
        this.subs.push(this.terminal.focused$.subscribe(() => {
            this.focused = true
            this.renderPost()
        }))
        this.subs.push(this.terminal.blurred$.subscribe(() => {
            this.focused = false
            this.renderPost()
        }))
        this.subs.push(this.terminal.sessionChanged$.subscribe(session => this.onSession(session)))
        if (this.terminal.frontend) {
            this.subs.push(this.terminal.frontend.bell$.subscribe(() => this.bell()))
            this.subs.push(this.terminal.frontend.input$.subscribe(data => {
                if (this.awaitingEnter && data.includes(13)) {
                    this.commandStartedAt = Date.now()
                    this.awaitingEnter = false
                }
            }))
        }
        this.focused = this.terminal.hasFocus
        this.onSession(this.terminal.session)
        this.updateProduction()
        this.fx.register(this)
    }

    private onSession (session: BaseSession | null): void {
        for (const s of this.sessionSubs) {
            s.unsubscribe()
        }
        this.sessionSubs = []
        if (!session) {
            return
        }
        this.host?.classList.remove('gs-fx-disconnected')
        this.flash('gs-fx-materialize', 700, 'connect')
        this.sessionSubs.push(session.closed$.subscribe(() => {
            this.host?.classList.add('gs-fx-disconnected')
            this.flash('gs-fx-static', 420, 'disconnect')
        }))
        this.sessionSubs.push(session.oscProcessor.commandMark$.subscribe(mark => {
            switch (mark.kind) {
                case 'command-start':
                    this.awaitingEnter = true
                    break
                case 'command-executed':
                    this.commandStartedAt = mark.timestamp
                    this.awaitingEnter = false
                    break
                case 'command-finished':
                    if (mark.exitCode) {
                        this.glitch()
                    }
                    this.finishCommand()
                    break
                case 'prompt-start':
                    this.finishCommand()
                    break
            }
        }))
    }

    private finishCommand (): void {
        if (this.commandStartedAt === null) {
            return
        }
        const seconds = (Date.now() - this.commandStartedAt) / 1000
        this.commandStartedAt = null
        const threshold = this.config.store.fx?.longCommandSeconds ?? 30
        if (seconds >= threshold && this.eventEnabled('longCommand')) {
            this.flash('gs-fx-complete', 1300, 'longCommand')
            if (!document.hasFocus() || !this.terminal.hasFocus) {
                this.notifications.info(`Command finished after ${Math.round(seconds)} s`, this.terminal.title)
            }
        }
    }

    private eventEnabled (name: string): boolean {
        return this.fx.enabled && this.config.store.fx?.events?.[name] !== false
    }

    private flash (cls: string, ms: number, event: string): void {
        if (!this.host || !this.eventEnabled(event)) {
            return
        }
        this.host.classList.remove(cls)
        // force restart of the CSS animation
        void this.host.offsetWidth
        this.host.classList.add(cls)
        setTimeout(() => this.host?.classList.remove(cls), ms)
    }

    private bell (): void {
        const now = Date.now()
        if (now - this.lastBell < BELL_MIN_INTERVAL_MS) {
            return
        }
        this.lastBell = now
        this.pulseUntil = performance.now() + 420
        this.flash('gs-fx-bell', 450, 'bell')
        this.fx.wake()
    }

    private glitch (): void {
        const now = Date.now()
        if (now - this.lastGlitch < GLITCH_MIN_INTERVAL_MS || !this.fx.motionAllowed) {
            this.flash('gs-fx-error-static', 900, 'commandError')
            return
        }
        this.lastGlitch = now
        this.flash('gs-fx-glitch', 180, 'commandError')
    }

    private updateProduction (): void {
        if (!this.host) {
            return
        }
        const profile: any = this.terminal.profile ?? {}
        const options = profile.options ?? {}
        const haystack = [profile.name, profile.group, options.host, options.user, this.terminal.title]
            .filter(Boolean).join(' ').toLowerCase()
        const patterns: string[] = this.config.store.fx?.productionPatterns ?? ['prod', 'production', 'prd']
        const isProd = this.eventEnabled('production') && patterns.some(p => {
            const escaped = p.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
            return new RegExp(`(^|[^a-z])${escaped}([^a-z]|$)`).test(haystack)
        })
        this.host.classList.toggle('gs-fx-prod', isProd)
    }

    private applyPreset (p: FxPreset): void {
        this.preset = p
        if (!this.host) {
            return
        }
        const style = this.host.style
        style.setProperty('--gs-fx-scan', String(p.scanlines))
        style.setProperty('--gs-fx-vignette', String(p.vignette))
        style.setProperty('--gs-fx-ambient-opacity', String(p.ambientOpacity))
        const post = this.fx.postProcessingEnabled
        this.host.classList.toggle('gs-fx-css-crt', !post && (p.scanlines > 0 || p.vignette > 0))
        if (!post) {
            this.restoreSource()
        }
        if (this.ambientCanvas) {
            this.ambientCanvas.style.display = p.ambient === 'none' ? 'none' : ''
            this.lastAmbientSize = ''
        }
        const ambientOn = p.ambient !== 'none' && p.ambientOpacity > 0
        this.host.classList.toggle('gs-fx-ambient-on', ambientOn)
        // let the scene show through the text area, not just the margins
        this.terminal.frontend?.setTransparentBackground(ambientOn)
        this.updateProduction()
        this.renderAmbient(performance.now(), true)
        this.renderPost()
    }

    private findSource (): HTMLCanvasElement | null {
        const addon = (this.terminal.frontend as any)?.webGLAddon
        const canvas = addon?._renderer?._canvas
        if (canvas instanceof HTMLCanvasElement && canvas.isConnected) {
            return canvas
        }
        const screen = this.host?.querySelector('.xterm-screen')
        if (!screen) {
            return null
        }
        let best: HTMLCanvasElement | null = null
        for (const c of Array.from(screen.querySelectorAll('canvas'))) {
            if (c === this.postCanvas) {
                continue
            }
            if (!best || c.width * c.height > best.width * best.height) {
                best = c
            }
        }
        return best
    }

    private ensurePostCanvas (source: HTMLCanvasElement): void {
        if (!this.postCanvas) {
            this.postCanvas = document.createElement('canvas')
            this.postCanvas.className = 'gs-fx-post'
            this.postCtx = this.postCanvas.getContext('2d')
        }
        if (this.postCanvas.parentElement !== source.parentElement || this.postCanvas.previousElementSibling !== source) {
            source.parentElement?.insertBefore(this.postCanvas, source.nextSibling)
        }
        if (this.postCanvas.width !== source.width || this.postCanvas.height !== source.height) {
            this.postCanvas.width = source.width
            this.postCanvas.height = source.height
        }
        const cssW = source.style.width || `${source.clientWidth}px`
        const cssH = source.style.height || `${source.clientHeight}px`
        if (this.postCanvas.style.width !== cssW) {
            this.postCanvas.style.width = cssW
        }
        if (this.postCanvas.style.height !== cssH) {
            this.postCanvas.style.height = cssH
        }
        this.postCanvas.style.left = source.style.left || '0px'
        this.postCanvas.style.top = source.style.top || '0px'
        this.postCanvas.style.display = ''
    }

    private restoreSource (): void {
        if (this.source) {
            this.source.style.opacity = ''
            // its buffer was cleared after the last copy: have xterm draw it again
            const xterm = (this.terminal.frontend as any)?.xterm
            xterm?.refresh?.(0, xterm.rows - 1)
        }
        if (this.postCanvas) {
            this.postCanvas.style.display = 'none'
        }
    }

    /** xterm just drew a frame: upload it in the same task and post-process */
    private onXtermRender (): void {
        if (!this.visible || !this.fx.postProcessingEnabled) {
            return
        }
        const source = this.findSource()
        if (!source?.width) {
            return
        }
        if (this.source && this.source !== source) {
            this.source.style.opacity = ''
        }
        this.source = source
        this.ensurePostCanvas(source)
        this.fx.renderer.upload(this.res, source)
        if (this.renderPost()) {
            source.style.opacity = '0'
            this.clearSource(source)
        }
    }

    /**
     * xterm's WebGL renderer never clears its canvas: it relies on the browser discarding
     * the drawing buffer after each presented frame. A hidden source canvas is not
     * presented, so with a see-through background old frames (every cursor position)
     * would pile up. The frame is already copied, so clear it here.
     */
    private clearSource (source: HTMLCanvasElement): void {
        const gl = source.getContext('webgl2')
        if (!gl || gl.isContextLost()) {
            return
        }
        gl.clearColor(0, 0, 0, 0)
        gl.clear(gl.COLOR_BUFFER_BIT)
    }

    private renderPost (): boolean {
        if (!this.postCtx || !this.res.uploaded || !this.fx.postProcessingEnabled || !this.visible) {
            return false
        }
        const p = this.preset
        const xterm = (this.terminal.frontend as any)?.xterm
        const cell = xterm?._core?._renderService?.dimensions?.device?.cell
        let cursor: [number, number] = [-1e5, -1e5]
        if (xterm && cell?.width) {
            const virtual = this.terminal.frontend?.virtualCursor
            const buf = xterm.buffer.active
            if (virtual) {
                // GhostLine draws its own caret while the terminal cursor is hidden
                cursor = [(virtual.col + 0.5) * cell.width, (virtual.row + 0.5) * cell.height]
            } else if (!xterm._core?.coreService?.isCursorHidden) {
                const row = buf.baseY + buf.cursorY - buf.viewportY
                if (row >= 0 && row < xterm.rows) {
                    cursor = [(buf.cursorX + 0.5) * cell.width, (row + 0.5) * cell.height]
                }
            }
        }
        const pulse = Math.max(0, (this.pulseUntil - performance.now()) / 420)
        const params: PostFxParams = {
            time: this.fx.time(),
            scale: window.devicePixelRatio || 1,
            bloom: p.bloom,
            bloomThreshold: p.bloomThreshold,
            scanlines: p.scanlines,
            chromatic: p.chromatic,
            vignette: p.vignette,
            grain: this.fx.motionAllowed ? p.grain : 0,
            cursorGlow: p.cursorGlow,
            focus: this.focused ? 1 : 0,
            pulse,
            cursor,
            cell: [cell?.width ?? 8, cell?.height ?? 16],
            accent: hexToRgb01(this.fx.accent[0]),
        }
        return this.fx.renderer.render(this.res, params, this.postCtx)
    }

    private renderAmbient (now: number, force = false): boolean {
        const p = this.preset
        if (!this.ambientCanvas || !this.ambientCtx || p.ambient === 'none' || !this.host) {
            return false
        }
        const dpr = window.devicePixelRatio || 1
        const w = Math.max(1, Math.floor(this.host.clientWidth * dpr))
        const h = Math.max(1, Math.floor(this.host.clientHeight * dpr))
        const sizeKey = `${w}x${h}`
        if (sizeKey !== this.lastAmbientSize) {
            this.ambientCanvas.width = w
            this.ambientCanvas.height = h
            this.lastAmbientSize = sizeKey
            force = true
        }
        const animate = this.fx.motionAllowed && p.ambientSpeed > 0
        if (!animate && !force) {
            return false
        }
        const t = animate ? now / 1000 : 0
        this.ambient.draw(this.ambientCtx, p.ambient, w, h, t, this.fx.accent, Math.max(0.05, p.ambientSpeed), dpr)
        return animate
    }

    tick (now: number): boolean {
        if (!this.visible || !this.host || this.disposed) {
            return false
        }
        let animating = this.renderAmbient(now)
        const p = this.preset
        const animatedPost = this.fx.motionAllowed && (p.grain > 0 || p.cursorGlow > 0 || performance.now() < this.pulseUntil)
        if (animatedPost && this.renderPost()) {
            animating = true
        }
        return animating
    }

    dispose (): void {
        this.disposed = true
        this.fx.unregister(this)
        this.restoreSource()
        this.terminal.frontend?.setTransparentBackground(false)
        this.xtermRenderDisposable?.dispose()
        this.observer?.disconnect()
        for (const s of [...this.subs, ...this.sessionSubs]) {
            s.unsubscribe()
        }
        this.fx.renderer.release(this.res)
        this.ambientCanvas?.remove()
        this.postCanvas?.remove()
        this.layer?.remove()
        this.host?.classList.remove('gs-fx-host', 'gs-fx-prod', 'gs-fx-css-crt', 'gs-fx-disconnected', 'gs-fx-ambient-on')
    }
}
