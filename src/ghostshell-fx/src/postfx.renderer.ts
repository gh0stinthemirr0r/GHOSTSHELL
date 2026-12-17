/**
 * GhostFX post-processing (F-203 / F-204).
 *
 * One WebGL2 context is shared by every terminal pane (Chromium caps live contexts at
 * ~16 and xterm already uses one per pane). Each frame xterm renders, the pane's canvas
 * is uploaded as a texture, run through bright-pass → separable blur (bloom) → composite
 * (chromatic aberration, scanlines, vignette, grain, cursor halo) and copied into a 2D
 * overlay canvas that sits exactly over xterm's canvas.
 *
 * The uniform set is a superset of Windows Terminal's PixelShaderSettings
 * (Time, Scale, Resolution, Background) — see docs F-203.
 */

const VERTEX = `#version 300 es
const vec2 P[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
out vec2 v_uv;
void main () {
    vec2 p = P[gl_VertexID];
    v_uv = p * 0.5 + 0.5;
    gl_Position = vec4(p, 0.0, 1.0);
}`

const BRIGHT = `#version 300 es
precision highp float;
uniform sampler2D u_src;
uniform float u_threshold;
in vec2 v_uv;
out vec4 o;
void main () {
    vec4 c = texture(u_src, v_uv);
    float l = max(c.r, max(c.g, c.b));
    float k = smoothstep(u_threshold, min(1.0, u_threshold + 0.35), l);
    o = c * k;
}`

const BLUR = `#version 300 es
precision highp float;
uniform sampler2D u_tex;
uniform vec2 u_dir;
in vec2 v_uv;
out vec4 o;
void main () {
    vec4 s = texture(u_tex, v_uv) * 0.2270270270;
    s += texture(u_tex, v_uv + u_dir * 1.3846153846) * 0.3162162162;
    s += texture(u_tex, v_uv - u_dir * 1.3846153846) * 0.3162162162;
    s += texture(u_tex, v_uv + u_dir * 3.2307692308) * 0.0702702703;
    s += texture(u_tex, v_uv - u_dir * 3.2307692308) * 0.0702702703;
    o = s;
}`

const COMPOSITE = `#version 300 es
precision highp float;
uniform sampler2D u_src;
uniform sampler2D u_bloom;
uniform vec2 u_resolution;   // device px  (WT: Resolution)
uniform float u_time;        // seconds    (WT: Time)
uniform float u_scale;       // DPI scale  (WT: Scale)
uniform float u_bloomK;
uniform float u_scan;
uniform float u_chroma;      // device px at corners
uniform float u_vignette;
uniform float u_grain;
uniform float u_cursorGlow;
uniform float u_focus;
uniform float u_pulse;
uniform vec2 u_cursor;       // device px, top-left origin
uniform vec2 u_cell;         // device px
uniform vec3 u_accent;
in vec2 v_uv;
out vec4 o;

float hash (vec2 p) {
    return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453);
}

void main () {
    vec2 px = 1.0 / u_resolution;
    vec2 c = v_uv - 0.5;
    float edge = dot(c, c) * 4.0;
    vec2 off = normalize(c + 1e-6) * u_chroma * px * edge;

    vec4 mid = texture(u_src, v_uv);
    vec4 rs = texture(u_src, v_uv + off);
    vec4 bs = texture(u_src, v_uv - off);
    vec4 col = vec4(rs.r, mid.g, bs.b, max(mid.a, max(rs.a, bs.a)));

    col += texture(u_bloom, v_uv) * u_bloomK * (0.7 + 0.3 * u_focus);

    vec2 frag = vec2(v_uv.x, 1.0 - v_uv.y) * u_resolution;
    vec2 d = (frag - u_cursor) / max(u_cell * vec2(1.4, 1.0), vec2(1.0));
    float g = exp(-dot(d, d) * 0.55) * u_cursorGlow * (0.35 + 0.65 * u_focus);
    g *= 0.85 + 0.15 * sin(u_time * 3.0);
    col += vec4(u_accent * g * 0.32, g * 0.32);

    float line = 0.5 + 0.5 * cos(frag.y * 3.14159265 / max(u_scale, 1.0));
    float s = u_scan * (1.0 - line);
    col.rgb *= 1.0 - s;
    col.a += s * 0.35 * (1.0 - col.a);

    float v = u_vignette * smoothstep(0.3, 1.3, edge);
    col.rgb *= 1.0 - v * 0.55;
    col.a += v * (1.0 - col.a);

    float n = hash(frag + fract(u_time * 7.0) * vec2(37.0, 17.0)) - 0.5;
    col.rgb += n * u_grain * col.a;

    col.rgb += u_accent * u_pulse * 0.10 * col.a;

    col = clamp(col, 0.0, 1.0);
    col.rgb = min(col.rgb, vec3(col.a));
    o = col;
}`

export interface PostFxParams {
    time: number
    scale: number
    bloom: number
    bloomThreshold: number
    scanlines: number
    chromatic: number
    vignette: number
    grain: number
    cursorGlow: number
    focus: number
    pulse: number
    cursor: [number, number]
    cell: [number, number]
    accent: [number, number, number]
}

/** GPU resources owned by one pane */
export class PanePostResources {
    w = 0
    h = 0
    src: WebGLTexture | null = null
    texA: WebGLTexture | null = null
    texB: WebGLTexture | null = null
    fboA: WebGLFramebuffer | null = null
    fboB: WebGLFramebuffer | null = null
    uploaded = false
}

interface Program {
    program: WebGLProgram
    uniforms: Record<string, WebGLUniformLocation | null>
}

export class PostFxRenderer {
    readonly canvas: HTMLCanvasElement
    private gl: WebGL2RenderingContext | null = null
    private bright: Program
    private blur: Program
    private composite: Program
    private vao: WebGLVertexArrayObject | null = null
    private black: WebGLTexture | null = null
    private lost = false
    lastFrameMs = 0

    constructor () {
        this.canvas = document.createElement('canvas')
        this.canvas.width = 16
        this.canvas.height = 16
        this.canvas.addEventListener('webglcontextlost', e => {
            e.preventDefault()
            this.lost = true
        })
        try {
            this.gl = this.canvas.getContext('webgl2', {
                alpha: true,
                premultipliedAlpha: true,
                antialias: false,
                depth: false,
                stencil: false,
                preserveDrawingBuffer: false,
                powerPreference: 'high-performance',
            })
            if (this.gl) {
                this.init(this.gl)
            }
        } catch (e) {
            console.warn('GhostFX: WebGL2 unavailable, falling back to CSS effects', e)
            this.gl = null
        }
    }

    get available (): boolean {
        return !!this.gl && !this.lost
    }

    private init (gl: WebGL2RenderingContext) {
        this.bright = this.link(gl, BRIGHT, ['u_src', 'u_threshold'])
        this.blur = this.link(gl, BLUR, ['u_tex', 'u_dir'])
        this.composite = this.link(gl, COMPOSITE, [
            'u_src', 'u_bloom', 'u_resolution', 'u_time', 'u_scale', 'u_bloomK', 'u_scan', 'u_chroma',
            'u_vignette', 'u_grain', 'u_cursorGlow', 'u_focus', 'u_pulse', 'u_cursor', 'u_cell', 'u_accent',
        ])
        this.vao = gl.createVertexArray()
        this.black = this.createTexture(gl, 1, 1)
    }

    private link (gl: WebGL2RenderingContext, fragment: string, uniforms: string[]): Program {
        const compile = (type: number, source: string) => {
            const shader = gl.createShader(type)!
            gl.shaderSource(shader, source)
            gl.compileShader(shader)
            if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
                throw new Error('GhostFX shader: ' + gl.getShaderInfoLog(shader))
            }
            return shader
        }
        const program = gl.createProgram()!
        gl.attachShader(program, compile(gl.VERTEX_SHADER, VERTEX))
        gl.attachShader(program, compile(gl.FRAGMENT_SHADER, fragment))
        gl.linkProgram(program)
        if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
            throw new Error('GhostFX link: ' + gl.getProgramInfoLog(program))
        }
        const map: Record<string, WebGLUniformLocation | null> = {}
        for (const u of uniforms) {
            map[u] = gl.getUniformLocation(program, u)
        }
        return { program, uniforms: map }
    }

    private createTexture (gl: WebGL2RenderingContext, w: number, h: number): WebGLTexture {
        const tex = gl.createTexture()!
        gl.bindTexture(gl.TEXTURE_2D, tex)
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, null)
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR)
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR)
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE)
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE)
        return tex
    }

    private ensureSize (gl: WebGL2RenderingContext, res: PanePostResources, w: number, h: number) {
        if (res.w === w && res.h === h && res.src) {
            return
        }
        this.release(res)
        res.w = w
        res.h = h
        res.src = this.createTexture(gl, w, h)
        const hw = Math.max(1, w >> 1)
        const hh = Math.max(1, h >> 1)
        res.texA = this.createTexture(gl, hw, hh)
        res.texB = this.createTexture(gl, hw, hh)
        res.fboA = gl.createFramebuffer()
        gl.bindFramebuffer(gl.FRAMEBUFFER, res.fboA)
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, res.texA, 0)
        res.fboB = gl.createFramebuffer()
        gl.bindFramebuffer(gl.FRAMEBUFFER, res.fboB)
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, res.texB, 0)
        gl.bindFramebuffer(gl.FRAMEBUFFER, null)
        res.uploaded = false
    }

    /** Upload xterm's freshly rendered canvas. Must run in the same task as xterm's render. */
    upload (res: PanePostResources, source: HTMLCanvasElement): void {
        const gl = this.gl
        if (!gl || this.lost || !source.width || !source.height) {
            return
        }
        this.ensureSize(gl, res, source.width, source.height)
        gl.bindTexture(gl.TEXTURE_2D, res.src)
        gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true)
        gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, true)
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, source)
        gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false)
        gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false)
        res.uploaded = true
    }

    /** Run the effect chain for one pane and paint the result into its overlay canvas */
    render (res: PanePostResources, p: PostFxParams, target: CanvasRenderingContext2D): boolean {
        const gl = this.gl
        if (!gl || this.lost || !res.uploaded) {
            return false
        }
        const t0 = performance.now()
        const { w, h } = res
        if (this.canvas.width < w || this.canvas.height < h) {
            this.canvas.width = Math.max(this.canvas.width, w)
            this.canvas.height = Math.max(this.canvas.height, h)
        }
        gl.bindVertexArray(this.vao)
        gl.disable(gl.BLEND)

        let bloomTex = this.black
        if (p.bloom > 0.001) {
            const hw = Math.max(1, w >> 1)
            const hh = Math.max(1, h >> 1)
            gl.viewport(0, 0, hw, hh)
            gl.useProgram(this.bright.program)
            gl.activeTexture(gl.TEXTURE0)
            gl.bindTexture(gl.TEXTURE_2D, res.src)
            gl.uniform1i(this.bright.uniforms.u_src, 0)
            gl.uniform1f(this.bright.uniforms.u_threshold, p.bloomThreshold)
            gl.bindFramebuffer(gl.FRAMEBUFFER, res.fboA)
            gl.drawArrays(gl.TRIANGLES, 0, 3)

            gl.useProgram(this.blur.program)
            gl.uniform1i(this.blur.uniforms.u_tex, 0)
            for (let pass = 0; pass < 2; pass++) {
                const spread = 1 + pass * 1.5
                gl.bindFramebuffer(gl.FRAMEBUFFER, res.fboB)
                gl.bindTexture(gl.TEXTURE_2D, res.texA)
                gl.uniform2f(this.blur.uniforms.u_dir, spread / hw, 0)
                gl.drawArrays(gl.TRIANGLES, 0, 3)
                gl.bindFramebuffer(gl.FRAMEBUFFER, res.fboA)
                gl.bindTexture(gl.TEXTURE_2D, res.texB)
                gl.uniform2f(this.blur.uniforms.u_dir, 0, spread / hh)
                gl.drawArrays(gl.TRIANGLES, 0, 3)
            }
            bloomTex = res.texA
        }

        gl.bindFramebuffer(gl.FRAMEBUFFER, null)
        gl.viewport(0, 0, w, h)
        gl.clearColor(0, 0, 0, 0)
        gl.clear(gl.COLOR_BUFFER_BIT)
        const u = this.composite.uniforms
        gl.useProgram(this.composite.program)
        gl.activeTexture(gl.TEXTURE0)
        gl.bindTexture(gl.TEXTURE_2D, res.src)
        gl.uniform1i(u.u_src, 0)
        gl.activeTexture(gl.TEXTURE1)
        gl.bindTexture(gl.TEXTURE_2D, bloomTex)
        gl.uniform1i(u.u_bloom, 1)
        gl.uniform2f(u.u_resolution, w, h)
        gl.uniform1f(u.u_time, p.time)
        gl.uniform1f(u.u_scale, p.scale)
        gl.uniform1f(u.u_bloomK, p.bloom * 1.6)
        gl.uniform1f(u.u_scan, p.scanlines)
        gl.uniform1f(u.u_chroma, p.chromatic)
        gl.uniform1f(u.u_vignette, p.vignette)
        gl.uniform1f(u.u_grain, p.grain)
        gl.uniform1f(u.u_cursorGlow, p.cursorGlow)
        gl.uniform1f(u.u_focus, p.focus)
        gl.uniform1f(u.u_pulse, p.pulse)
        gl.uniform2f(u.u_cursor, p.cursor[0], p.cursor[1])
        gl.uniform2f(u.u_cell, p.cell[0], p.cell[1])
        gl.uniform3f(u.u_accent, p.accent[0], p.accent[1], p.accent[2])
        gl.drawArrays(gl.TRIANGLES, 0, 3)
        gl.activeTexture(gl.TEXTURE0)

        target.clearRect(0, 0, w, h)
        target.drawImage(this.canvas, 0, this.canvas.height - h, w, h, 0, 0, w, h)
        this.lastFrameMs = performance.now() - t0
        return true
    }

    release (res: PanePostResources): void {
        const gl = this.gl
        if (!gl) {
            return
        }
        for (const t of [res.src, res.texA, res.texB]) {
            if (t) {
                gl.deleteTexture(t)
            }
        }
        for (const f of [res.fboA, res.fboB]) {
            if (f) {
                gl.deleteFramebuffer(f)
            }
        }
        res.src = res.texA = res.texB = null
        res.fboA = res.fboB = null
        res.w = res.h = 0
        res.uploaded = false
    }
}
