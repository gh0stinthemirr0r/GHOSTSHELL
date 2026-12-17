/**
 * Pure helpers for the container (F-611) and remote desktop (F-603) sessions: the command
 * lines they run and the files they hand to external clients. Unit-tested.
 */

export interface ContainerOptions {
    engine: 'docker' | 'podman' | 'kubectl'
    /** container id or pod name */
    target: string
    namespace: string
    container: string
    action: 'shell' | 'logs'
    image: string
}

export interface ContainerInfo {
    id: string
    name: string
    image: string
}

export interface PodInfo {
    namespace: string
    name: string
    containers: string[]
}

export interface RdpOptions {
    host: string
    port: number
    user: string
    domain: string
    fullscreen: boolean
    width: number
    height: number
    multimon: boolean
    gateway: string
    admin: boolean
    redirectClipboard: boolean
    redirectDrives: boolean
}

const SHELL = 'if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi'

/** The command line a container session runs */
export function containerCommand (o: ContainerOptions): { command: string, args: string[] } {
    if (o.engine === 'kubectl') {
        const where = ['-n', o.namespace || 'default', o.target, ...o.container ? ['-c', o.container] : []]
        return o.action === 'logs'
            ? { command: 'kubectl', args: ['logs', '-f', '--tail=200', ...where] }
            : { command: 'kubectl', args: ['exec', '-it', ...where, '--', 'sh', '-c', SHELL] }
    }
    return o.action === 'logs'
        ? { command: o.engine, args: ['logs', '-f', '--tail', '200', o.target] }
        : { command: o.engine, args: ['exec', '-it', o.target, 'sh', '-c', SHELL] }
}

/** `docker ps --format "{{json .}}"` / `podman ps --format "{{json .}}"` output */
export function parseContainerList (output: string): ContainerInfo[] {
    const out: ContainerInfo[] = []
    for (const line of output.split(/\r?\n/)) {
        if (!line.trim().startsWith('{')) {
            continue
        }
        try {
            const c = JSON.parse(line)
            const id = String(c.ID ?? c.Id ?? '')
            if (!id) {
                continue
            }
            const names = Array.isArray(c.Names) ? c.Names[0] : c.Names ?? c.Name
            out.push({ id, name: String(names ?? id).replace(/^\//, ''), image: String(c.Image ?? '') })
        } catch {
            // skip lines that are not JSON
        }
    }
    return out
}

/** Running pods from `kubectl get pods -A -o json` */
export function parsePodList (json: string, limit = 500): PodInfo[] {
    const data = JSON.parse(json)
    const pods: PodInfo[] = []
    for (const pod of data.items ?? []) {
        if (pod.status?.phase !== 'Running' || !pod.metadata?.name) {
            continue
        }
        pods.push({
            namespace: pod.metadata.namespace ?? 'default',
            name: pod.metadata.name,
            containers: (pod.spec?.containers ?? []).map((c: any) => String(c.name)).filter(Boolean),
        })
        if (pods.length >= limit) {
            break
        }
    }
    return pods
}

/** A .rdp file for the Windows Remote Desktop client */
export function rdpFile (o: RdpOptions): string {
    const user = o.user ? o.domain ? `${o.domain}\\${o.user}` : o.user : ''
    const clean = (s: string) => s.replace(/[\r\n]/g, '')
    const lines = [
        `full address:s:${clean(o.host)}${o.port && o.port !== 3389 ? `:${o.port}` : ''}`,
        `screen mode id:i:${o.fullscreen ? 2 : 1}`,
        `desktopwidth:i:${o.width || 1600}`,
        `desktopheight:i:${o.height || 900}`,
        `use multimon:i:${o.multimon ? 1 : 0}`,
        `redirectclipboard:i:${o.redirectClipboard ? 1 : 0}`,
        // warn about and refuse servers whose identity cannot be verified
        'authentication level:i:2',
        'prompt for credentials:i:0',
    ]
    if (user) {
        lines.push(`username:s:${clean(user)}`)
    }
    if (o.redirectDrives) {
        lines.push('drivestoredirect:s:*')
    }
    if (o.admin) {
        lines.push('administrative session:i:1')
    }
    if (o.gateway) {
        lines.push(`gatewayhostname:s:${clean(o.gateway)}`, 'gatewayusagemethod:i:1', 'gatewayprofileusagemethod:i:1')
    }
    return lines.join('\r\n') + '\r\n'
}

/** FreeRDP arguments for Linux */
export function freeRdpArguments (o: RdpOptions): string[] {
    return [
        `/v:${o.host}:${o.port || 3389}`,
        ...o.user ? [`/u:${o.user}`] : [],
        ...o.domain ? [`/d:${o.domain}`] : [],
        o.fullscreen ? '/f' : `/size:${o.width || 1600}x${o.height || 900}`,
        ...o.multimon ? ['/multimon'] : [],
        ...o.gateway ? [`/g:${o.gateway}`] : [],
        ...o.admin ? ['/admin'] : [],
        ...o.redirectClipboard ? ['+clipboard'] : [],
        ...o.redirectDrives ? ['/drive:home,' + (process.env.HOME ?? '~')] : [],
    ]
}

/** host:display (display < 100 → port 5900 + display), host::port, [ipv6]:display, or a bare IPv6 address */
export function parseVncAddress (query: string): { host: string, port: number }|null {
    const q = query.trim()
    const m = /^\[([^\]]+)\](?:(::?)(\d+))?$/.exec(q) ?? /^([^:\s/@]+)(?:(::?)(\d+))?$/.exec(q)
    if (!m) {
        return /^[0-9a-f]*:[0-9a-f:]+$/i.test(q) ? { host: q, port: 5900 } : null
    }
    const n = m[3] ? parseInt(m[3], 10) : 0
    const port = !m[3] ? 5900 : m[2] === '::' || n >= 100 ? n : 5900 + n
    return port > 0 && port < 65536 ? { host: m[1], port } : null
}

/**
 * An RDP address as typed in the connection picker: `host`, `host:port`, `user@host`,
 * `DOMAIN\user@host:port`, `[2001:db8::1]:3390`, optionally after `rdp://`. Null when it is not one.
 */
export function parseRdpAddress (query: string): { host: string, port: number, user: string, domain: string }|null {
    let q = query.trim().replace(/^rdp:\/\//i, '')
    if (!q || /\s/.test(q)) {
        return null
    }
    let user = ''
    let domain = ''
    const at = q.lastIndexOf('@')
    if (at > 0) {
        user = q.slice(0, at)
        q = q.slice(at + 1)
        const slash = user.indexOf('\\')
        if (slash > 0) {
            domain = user.slice(0, slash)
            user = user.slice(slash + 1)
        }
    }
    const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(q) ?? /^([^:/\\[\]]+)(?::(\d+))?$/.exec(q)
    if (!m) {
        return null
    }
    const port = m[2] ? parseInt(m[2], 10) : 3389
    return port > 0 && port < 65536 ? { host: m[1], port, user, domain } : null
}
