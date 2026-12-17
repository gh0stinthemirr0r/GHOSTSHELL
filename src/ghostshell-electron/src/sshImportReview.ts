import { isIP } from 'net'

function endpoint (s: string) {
    const m = /^(?:\[([^\]]+)\]|([\w.-]+))(?::(\d+))?$/.exec(s)
    if (!m || (m[1] && isIP(m[1]) !== 6)) { throw new Error('Unsupported SSH host format') }
    const port = m[3] ? Number(m[3]) : undefined
    if (port !== undefined && (!port || port > 65535)) { throw new Error('Invalid SSH port') }
    return { host: m[1] || m[2], port }
}

export function jumpChain (value: string) {
    const parts = value.split(',')
    if (parts.length > 8) { throw new Error('Too many jump hosts') }
    return parts.map(el => {
        const split = el.lastIndexOf('@')
        const user = split === -1 ? undefined : el.slice(0, split)
        if (user !== undefined && !/^[\w.@-]+$/.test(user)) { throw new Error('Invalid jump user') }
        return { user, ...endpoint(el.slice(split + 1)) }
    })
}

export function forwardEndpoints (details: string, dynamic: boolean) {
    const fields = details.trim().split(/\s+/)
    if (fields.length !== (dynamic ? 1 : 2)) { throw new Error('Unsupported SSH forward') }
    const bind = endpoint(/^\d+$/.test(fields[0]) ? '127.0.0.1:' + fields[0] : fields[0])
    const target = dynamic ? { host: '', port: 0 } : endpoint(fields[1])
    if (!bind.port || target.port === undefined) { throw new Error('Missing port') }
    return { host: bind.host, port: bind.port, targetAddress: target.host, targetPort: target.port }
}
