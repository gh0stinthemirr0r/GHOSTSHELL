/** One child per workbench. This transport never records request payloads or child errors. */
export interface VaultChild {
    on (event: 'exit'|'error'|'message'|'spawn', handler: (message?: any) => void): unknown
    postMessage (message: unknown): void
    kill (): boolean
}
export type VaultReply = { ok: true, value: unknown } | { ok: false, error: string }
const LOCKED: VaultReply = { ok: false, error: 'Vault is locked' }
const INVALID: VaultReply = { ok: false, error: 'Invalid vault request' }
const OPEN = new Set(['create', 'unlock', 'unlockKit', 'restore', 'migrate'])
const RECORD = new Set(['fileKey', 'sealConfig'])
const OPERATIONS = new Set([...OPEN, ...RECORD, 'confirm', 'discard', 'openConfig', 'getSecret', 'list',
    'add', 'update', 'remove', 'rotate', 'replace', 'kit', 'escrow', 'drop', 'stageEscrow', 'stageLegacy',
    'exportLegacy', 'share', 'backup', 'signCase', 'signTeam', 'sealSync', 'openSync', 'previewBundle', 'importBundle', 'check'])

/** Limit work queued for the privileged child. Only accept ordinary structured data. */
export function validVaultRequest (request: any, synchronous = false): boolean {
    if (!request || typeof request !== 'object' || Array.isArray(request) ||
        !(synchronous ? RECORD : OPERATIONS).has(request.op)) { return false }
    if (!OPEN.has(request.op) && (typeof request.handle !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(request.handle))) { return false }
    let remaining = 96 * 1024 * 1024
    let nodes = 500000
    const stack = new Set<object>()
    const visit = (value: any, depth: number): boolean => {
        if (depth > 64 || --nodes < 0) { return false }
        if (typeof value === 'string') { return (remaining -= Buffer.byteLength(value)) >= 0 }
        if (value == null || typeof value === 'boolean') { return true }
        if (typeof value === 'number') { return Number.isFinite(value) }
        if (typeof value !== 'object' || stack.has(value)) { return false }
        if (value instanceof Uint8Array) { return (remaining -= value.byteLength) >= 0 }
        if (Array.isArray(value) && value.length > nodes) { return false }
        if (!Array.isArray(value) && Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) { return false }
        stack.add(value)
        const keys = Object.keys(value)
        if (Array.isArray(value) && keys.length !== value.length) { return false }
        for (const key of keys) {
            if ((remaining -= Buffer.byteLength(key)) < 0 || !visit(value[key], depth + 1)) { return false }
        }
        stack.delete(value)
        return true
    }
    return visit(request, 0)
}

interface Channel {
    child: VaultChild
    waiting: Map<number, { resolve: (reply: VaultReply) => void, timer: ReturnType<typeof setTimeout> }>
}

export class VaultTransport<Owner> {
    private channels = new Map<Owner, Channel>()
    private sequence = 0
    private blocked = new Set<string>()

    constructor (
        private launch: () => VaultChild,
        private lost: (owner: Owner) => void,
        private progress: (owner: Owner, fraction: number) => void,
        private timeout = 120000,
    ) {}

    private create (owner: Owner): Channel {
        const child = this.launch()
        const channel: Channel = { child, waiting: new Map() }
        this.channels.set(owner, channel)
        const current = () => this.channels.get(owner) === channel
        const fail = () => {
            if (!current()) { return }
            this.close(owner)
            this.lost(owner)
        }
        // kill() can fail before Chromium has assigned the new process a PID.
        child.on('spawn', () => { if (!current()) { try { child.kill() } catch { /* already exited */ } } })
        child.on('error', fail)
        child.on('exit', fail)
        child.on('message', message => {
            if (!current()) { return }
            if (message?.kind === 'progress') {
                const fraction = message.fraction
                if (channel.waiting.size && Number.isFinite(fraction) && fraction >= 0 && fraction <= 1) {
                    this.progress(owner, fraction)
                }
                return
            }
            const call = channel.waiting.get(message?.id)
            if (!call) { return }
            if (typeof message.ok !== 'boolean' || (!message.ok && typeof message.error !== 'string')) { fail(); return }
            clearTimeout(call.timer)
            channel.waiting.delete(message.id)
            call.resolve(message.ok ? { ok: true, value: message.value } : { ok: false, error: message.error })
        })
        return channel
    }

    async request (owner: Owner, request: any, synchronous = false): Promise<VaultReply> {
        if (this.blocked.size) { return LOCKED }
        if (!validVaultRequest(request, synchronous)) { return INVALID }
        let channel = this.channels.get(owner)
        if (!channel) {
            if (!OPEN.has(request.op)) { return LOCKED }
            try { channel = this.create(owner) } catch {
                this.close(owner)
                return { ok: false, error: 'GhostVault process unavailable' }
            }
        }
        if (channel.waiting.size >= 24) { return { ok: false, error: 'Another vault operation is still running' } }
        const id = ++this.sequence
        const selected = channel
        return new Promise<VaultReply>(resolve => {
            const fail = () => {
                if (this.channels.get(owner) !== selected) { return }
                this.close(owner)
                this.lost(owner)
            }
            const timer = setTimeout(fail, synchronous ? Math.min(15000, this.timeout) : this.timeout)
            selected.waiting.set(id, { resolve, timer })
            try { selected.child.postMessage({ id, request }) } catch { fail() }
        })
    }

    started (owner: Owner): boolean { return this.channels.has(owner) }

    close (owner: Owner): void {
        const channel = this.channels.get(owner)
        if (!channel) { return }
        this.channels.delete(owner)
        for (const call of channel.waiting.values()) {
            clearTimeout(call.timer)
            call.resolve(LOCKED)
        }
        channel.waiting.clear()
        try { channel.child.kill() } catch { /* the OS may already have ended the process */ }
    }

    closeAll (): void {
        for (const owner of this.channels.keys()) { this.close(owner) }
    }

    pause (reason: string): void { this.blocked.add(reason); this.closeAll() }
    resume (reason: string): void { this.blocked.delete(reason) }
}
