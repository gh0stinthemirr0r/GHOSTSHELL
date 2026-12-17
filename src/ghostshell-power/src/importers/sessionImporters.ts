/**
 * Session importers (F-309): SecureCRT (session .ini folders and XML exports), MobaXterm
 * (.mxtsessions / MobaXterm.ini), PuTTY and WinSCP (registry via `reg query`, WinSCP.ini),
 * Windows Terminal SSH profiles and CSV.
 *
 * Clean-room: written from the formats as they appear in the products' own exports and
 * public documentation. Passwords are never imported. Pure module (no Angular), so every
 * format is unit-tested.
 */

export type ImportedType = 'ssh' | 'telnet' | 'socket' | 'serial' | 'rdp' | 'vnc'

export interface ImportedSession {
    name: string
    folder: string[]
    type: ImportedType
    host?: string
    port?: number
    user?: string
    keyFile?: string
    jumpHost?: string
    serialPort?: string
    baudRate?: number
}

export interface SkippedSession {
    name: string
    reason: string
}

export interface ImportResult {
    sessions: ImportedSession[]
    skipped: SkippedSession[]
}

export const DEFAULT_PORTS: Record<ImportedType, number|undefined> = {
    ssh: 22, telnet: 23, socket: undefined, serial: undefined, rdp: 3389, vnc: 5900,
}

function emptyResult (): ImportResult {
    return { sessions: [], skipped: [] }
}

function validPort (value: number|undefined): number|undefined {
    return value !== undefined && Number.isInteger(value) && value > 0 && value < 65536 ? value : undefined
}

/** "user@host" → user and host */
function splitUserHost (value: string): { user?: string, host: string } {
    const at = value.lastIndexOf('@')
    return at > 0 ? { user: value.slice(0, at), host: value.slice(at + 1) } : { host: value }
}

/** Identity for duplicate detection */
export function sessionKey (s: { type: string, host?: string, port?: number, user?: string, serialPort?: string }): string {
    return [s.type, (s.host ?? s.serialPort ?? '').toLowerCase(), s.port ?? '', (s.user ?? '').toLowerCase()].join('|')
}

// ------------------------------------------------------------------- SecureCRT

const SECURECRT_LINE = /^([SDZB]):"([^"]+)"=(.*)$/

/** Empty text counts as not set */
function orUndefined (text: string|undefined): string|undefined {
    return text ? text : undefined
}

function secureCrtSession (name: string, folder: string[], values: Map<string, string>, dword: (key: string) => number|undefined): ImportedSession|SkippedSession {
    const protocol = (values.get('Protocol Name') ?? '').trim()
    const host = values.get('Hostname')?.trim()
    const user = orUndefined(values.get('Username')?.trim())
    switch (protocol.toLowerCase()) {
        case 'ssh2':
        case 'ssh1': {
            if (!host) {
                return { name, reason: 'no host name' }
            }
            const keyFile = orUndefined(values.get('Identity Filename V2')?.replace(/::.*$/, '').trim())
            return {
                name, folder, type: 'ssh', host, user, keyFile,
                port: validPort(dword(protocol === 'SSH1' ? '[SSH1] Port' : '[SSH2] Port')) ?? 22,
            }
        }
        case 'telnet':
        case 'raw':
            if (!host) {
                return { name, reason: 'no host name' }
            }
            return {
                name, folder, host, user,
                type: protocol.toLowerCase() === 'raw' ? 'socket' : 'telnet',
                port: validPort(dword('Port')) ?? (protocol.toLowerCase() === 'raw' ? undefined : 23),
            }
        case 'serial': {
            const serialPort = values.get('Com Port')?.trim()
            if (!serialPort) {
                return { name, reason: 'no serial port' }
            }
            return { name, folder, type: 'serial', serialPort, baudRate: dword('Baud Rate') ?? 9600 }
        }
        default:
            return { name, reason: protocol ? `${protocol} sessions are not supported` : 'no protocol' }
    }
}

/** One SecureCRT session file (Config\Sessions\…\name.ini); `relativePath` is inside the Sessions folder */
export function parseSecureCrtIni (text: string, relativePath: string): ImportedSession|SkippedSession|null {
    const parts = relativePath.replace(/\\/g, '/').split('/').filter(Boolean)
    const file = parts.pop() ?? ''
    if (!/\.ini$/i.test(file) || /^__FolderData__\.ini$/i.test(file) || (/^default\.ini$/i.test(file) && !parts.length)) {
        return null
    }
    const values = new Map<string, string>()
    const kinds = new Map<string, string>()
    for (const line of text.split(/\r?\n/)) {
        const m = SECURECRT_LINE.exec(line)
        if (m) {
            values.set(m[2], m[3])
            kinds.set(m[2], m[1])
        }
    }
    const dword = (key: string) => {
        const v = values.get(key)
        return v !== undefined && kinds.get(key) === 'D' && /^[0-9a-f]+$/i.test(v.trim()) ? parseInt(v.trim(), 16) : undefined
    }
    return secureCrtSession(file.replace(/\.ini$/i, ''), parts, values, dword)
}

export function importSecureCrtFiles (files: { path: string, text: string }[]): ImportResult {
    const result = emptyResult()
    for (const f of files) {
        const parsed = parseSecureCrtIni(f.text, f.path)
        if (parsed) {
            if ('reason' in parsed) {
                result.skipped.push(parsed)
            } else {
                result.sessions.push(parsed)
            }
        }
    }
    return result
}

function decodeXmlEntities (text: string): string {
    return text.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_, e: string) => {
        switch (e.toLowerCase()) {
            case 'amp': return '&'
            case 'lt': return '<'
            case 'gt': return '>'
            case 'quot': return '"'
            case 'apos': return '\''
        }
        return String.fromCodePoint(e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10))
    })
}

/** SecureCRT "Export Settings" XML: <key name="Sessions"> with nested folder and session keys */
export function importSecureCrtXml (text: string): ImportResult {
    const result = emptyResult()
    const stack: { name: string, values: Map<string, string>, dwords: Map<string, number> }[] = []
    const token = /<key\s+name="([^"]*)"\s*(\/?)>|<\/key>|<(string|dword)\s+name="([^"]*)"\s*>([\s\S]*?)<\/\3>/g
    for (let m: (string|undefined)[]|null = token.exec(text); m; m = token.exec(text)) {
        if (m[0]!.startsWith('</key')) {
            const node = stack.pop()
            if (!node) {
                continue
            }
            const path = stack.map(s => s.name)
            const inSessions = path.indexOf('Sessions')
            if (inSessions >= 0 && (node.values.has('Hostname') || node.values.has('Protocol Name'))) {
                const parsed = secureCrtSession(node.name, path.slice(inSessions + 1), node.values, key => node.dwords.get(key))
                if ('reason' in parsed) {
                    result.skipped.push(parsed)
                } else {
                    result.sessions.push(parsed)
                }
            }
        } else if (m[1] !== undefined && m[0]!.startsWith('<key')) {
            if (m[2] !== '/') {
                stack.push({ name: decodeXmlEntities(m[1]), values: new Map(), dwords: new Map() })
            }
        } else if (m[3] && stack.length) {
            const node = stack[stack.length - 1]
            // the string/dword alternative always captures a name and a (possibly empty) value
            const name = decodeXmlEntities(m[4] ?? '')
            const value = decodeXmlEntities(m[5] ?? '')
            node.values.set(name, value)
            if (m[3] === 'dword' && /^\d+$/.test(value.trim())) {
                node.dwords.set(name, parseInt(value.trim(), 10))
            }
        }
    }
    return result
}

// ------------------------------------------------------------------- MobaXterm

const MOBA_TYPES: Record<string, ImportedType|string> = {
    '0': 'ssh', '1': 'telnet', '2': 'Rsh', '3': 'XDMCP', '4': 'rdp', '5': 'vnc', '6': 'FTP', '7': 'SFTP', '8': 'serial',
    '9': 'File', '10': 'Shell', '11': 'Browser', '12': 'Mosh', '13': 'S3', '14': 'WSL',
}

function decodeMoba (text: string): string {
    return text
        .replace(/__DIEZE__/g, '#')
        .replace(/__PTVIRG__/g, ';')
        .replace(/__PIPE__/g, '|')
        .replace(/__DBLQUO__/g, '"')
        .replace(/__PERCENT__/g, '%')
}

/** MobaXterm session export (.mxtsessions) or MobaXterm.ini: [Bookmarks…] sections */
export function importMobaXterm (text: string): ImportResult {
    const result = emptyResult()
    let inBookmarks = false
    let folder: string[] = []
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.trim()
        if (/^\[.*\]$/.test(line)) {
            inBookmarks = /^\[Bookmarks(_\d+)?\]$/i.test(line)
            folder = []
            continue
        }
        if (!inBookmarks || !line) {
            continue
        }
        const eq = line.indexOf('=')
        if (eq <= 0) {
            continue
        }
        const key = line.slice(0, eq)
        const value = line.slice(eq + 1)
        if (key === 'SubRep') {
            folder = value.split('\\').map(decodeMoba).filter(Boolean)
            continue
        }
        if (key === 'ImgNum' || !value.startsWith('#')) {
            continue
        }
        const name = decodeMoba(key)
        const settings = value.split('#')[2] ?? ''
        const f = settings.split('%').map(decodeMoba)
        const kind = MOBA_TYPES[f[0]] ?? `type ${f[0]}`
        switch (kind) {
            case 'ssh':
            case 'telnet':
            case 'rdp':
            case 'vnc': {
                const host = f[1]?.trim()
                if (!host) {
                    result.skipped.push({ name, reason: 'no host name' })
                    break
                }
                result.sessions.push({
                    name, folder: [...folder], type: kind, host,
                    port: validPort(parseInt(f[2], 10)) ?? DEFAULT_PORTS[kind],
                    user: f[3]?.trim() || undefined,
                })
                break
            }
            case 'serial': {
                const serialPort = /COM\d+/i.exec(f[1] ?? '')?.[0]?.toUpperCase()
                if (!serialPort) {
                    result.skipped.push({ name, reason: 'no serial port' })
                    break
                }
                result.sessions.push({ name, folder: [...folder], type: 'serial', serialPort, baudRate: parseInt(f[2], 10) || 9600 })
                break
            }
            default:
                result.skipped.push({ name, reason: `${kind} sessions are not supported` })
        }
    }
    return result
}

// ------------------------------------------------------------ registry (reg query)

export interface RegistryKey {
    path: string
    values: Partial<Record<string, { type: string, value: string }>>
}

/** Output of `reg query <key> /s` */
export function parseRegQuery (text: string): RegistryKey[] {
    const keys: RegistryKey[] = []
    let current: RegistryKey|null = null
    for (const raw of text.split(/\r?\n/)) {
        if (raw.startsWith('HKEY_')) {
            current = { path: raw.trim(), values: {} }
            keys.push(current)
            continue
        }
        const m: (string|undefined)[]|null = /^\s{4}(.+?)\s{4}(REG_[A-Z_]+)(?:\s{4}(.*))?$/.exec(raw)
        if (m && current) {
            current.values[m[1]!] = { type: m[2]!, value: m[3] ?? '' }
        }
    }
    return keys
}

function regNumber (v: { type: string, value: string }|undefined): number|undefined {
    if (!v) {
        return undefined
    }
    const n = v.type === 'REG_DWORD' ? parseInt(v.value, 16) : parseInt(v.value, 10)
    return Number.isNaN(n) ? undefined : n
}

/** PuTTY names its session keys with %XX escapes */
function decodePercent (text: string): string {
    return text.replace(/%([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
}

/** `reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s` */
export function importPuttyRegistry (text: string): ImportResult {
    const result = emptyResult()
    for (const key of parseRegQuery(text)) {
        const m = /\\Sessions\\([^\\]+)$/i.exec(key.path)
        if (!m) {
            continue
        }
        const name = decodePercent(m[1])
        if (name === 'Default Settings') {
            continue
        }
        const v = key.values
        const protocol = (v.Protocol?.value ?? 'ssh').toLowerCase()
        const hostField = v.HostName?.value.trim() ?? ''
        const { user: hostUser, host } = splitUserHost(hostField)
        const userField = v.UserName?.value.trim()
        const user = userField ? userField : hostUser
        if (protocol === 'serial') {
            const serialPort = v.SerialLine?.value.trim()
            if (!serialPort) {
                result.skipped.push({ name, reason: 'no serial port' })
                continue
            }
            result.sessions.push({ name, folder: [], type: 'serial', serialPort, baudRate: regNumber(v.SerialSpeed) ?? 9600 })
            continue
        }
        if (!['ssh', 'telnet', 'raw'].includes(protocol)) {
            result.skipped.push({ name, reason: `${protocol} sessions are not supported` })
            continue
        }
        if (!host) {
            result.skipped.push({ name, reason: 'no host name' })
            continue
        }
        const type: ImportedType = protocol === 'raw' ? 'socket' : protocol as ImportedType
        result.sessions.push({
            name, folder: [], type, host, user: orUndefined(user),
            port: validPort(regNumber(v.PortNumber)) ?? DEFAULT_PORTS[type],
            keyFile: orUndefined(v.PublicKeyFile?.value.trim()),
        })
    }
    return result
}

function winScpSession (name: string, folder: string[], get: (key: string) => string|undefined, num: (key: string) => number|undefined): ImportedSession|SkippedSession {
    const protocol = num('FSProtocol') ?? 2
    // 0 SCP, 1 SFTP with SCP fallback, 2 SFTP: all reach an SSH server
    if (![0, 1, 2].includes(protocol)) {
        return { name, reason: protocol === 5 ? 'FTP sessions are not supported' : 'only SFTP and SCP sessions can be imported' }
    }
    const host = get('HostName')?.trim()
    if (!host) {
        return { name, reason: 'no host name' }
    }
    return {
        name, folder, type: 'ssh', host,
        port: validPort(num('PortNumber')) ?? 22,
        user: orUndefined(get('UserName')?.trim()),
        keyFile: decodePercent(get('PublicKeyFile') ?? '').trim() || undefined,
    }
}

function splitWinScpName (encoded: string): { name: string, folder: string[] } {
    const parts = decodePercent(encoded).split('/').filter(Boolean)
    return { name: parts.pop() ?? encoded, folder: parts }
}

/** WinSCP.ini: [Sessions\Folder/Name] sections */
export function importWinScpIni (text: string): ImportResult {
    const result = emptyResult()
    let section: { name: string, folder: string[], values: Map<string, string> }|null = null
    const flush = () => {
        if (section && section.name !== 'Default Settings') {
            const s = section
            const parsed = winScpSession(s.name, s.folder, k => s.values.get(k), k => {
                const v = s.values.get(k)
                return v !== undefined && /^\d+$/.test(v) ? parseInt(v, 10) : undefined
            })
            if ('reason' in parsed) {
                result.skipped.push(parsed)
            } else {
                result.sessions.push(parsed)
            }
        }
        section = null
    }
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.trim()
        const header = /^\[(.*)\]$/.exec(line)
        if (header) {
            flush()
            const m = /^Sessions\\(.+)$/i.exec(header[1])
            if (m) {
                section = { ...splitWinScpName(m[1]), values: new Map() }
            }
            continue
        }
        const eq = line.indexOf('=')
        if (section && eq > 0) {
            section.values.set(line.slice(0, eq), line.slice(eq + 1))
        }
    }
    flush()
    return result
}

/** `reg query "HKCU\Software\Martin Prikryl\WinSCP 2\Sessions" /s` */
export function importWinScpRegistry (text: string): ImportResult {
    const result = emptyResult()
    for (const key of parseRegQuery(text)) {
        const m = /\\Sessions\\([^\\]+)$/i.exec(key.path)
        if (!m) {
            continue
        }
        const { name, folder } = splitWinScpName(m[1])
        if (name === 'Default Settings') {
            continue
        }
        const parsed = winScpSession(name, folder, k => key.values[k]?.value, k => regNumber(key.values[k]))
        if ('reason' in parsed) {
            result.skipped.push(parsed)
        } else {
            result.sessions.push(parsed)
        }
    }
    return result
}

// ------------------------------------------------------------ Windows Terminal

/** settings.json allows comments and trailing commas */
export function stripJsonComments (text: string): string {
    let out = ''
    let inString = false
    for (let i = 0; i < text.length; i++) {
        const ch = text[i]
        if (inString) {
            out += ch
            if (ch === '\\') {
                out += text[++i] ?? ''
            } else if (ch === '"') {
                inString = false
            }
        } else if (ch === '"') {
            inString = true
            out += ch
        } else if (ch === '/' && text[i + 1] === '/') {
            while (i < text.length && text[i] !== '\n') {
                i++
            }
            out += '\n'
        } else if (ch === '/' && text[i + 1] === '*') {
            i += 2
            while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
                i++
            }
            i++
        } else {
            out += ch
        }
    }
    return out.replace(/,(\s*[}\]])/g, '$1')
}

/**
 * Split a command line into arguments (quotes, no expansion). As on Windows, a backslash is
 * literal (paths) except in \" inside quotes.
 */
export function splitCommandLine (line: string): string[] {
    const args: string[] = []
    const re = /"((?:\\"|[^"])*)"|'([^']*)'|(\S+)/g
    for (let m: (string|undefined)[]|null = re.exec(line); m; m = re.exec(line)) {
        args.push(m[1] !== undefined ? m[1].replace(/\\"/g, '"') : m[2] ?? m[3] ?? '')
    }
    return args
}

/** An `ssh …` command line → session fields */
export function parseSshCommand (commandLine: string): { host: string, port?: number, user?: string, keyFile?: string, jumpHost?: string }|null {
    const args = splitCommandLine(commandLine)
    const start = args.findIndex(a => /(^|[\\/])ssh(\.exe)?$/i.test(a))
    if (start < 0) {
        return null
    }
    let port: number|undefined = undefined
    let user: string|undefined = undefined
    let keyFile: string|undefined = undefined
    let jumpHost: string|undefined = undefined
    let destination: string|undefined = undefined
    const withValue = new Set(['-p', '-l', '-i', '-J', '-o', '-F', '-b', '-c', '-D', '-E', '-e', '-I', '-L', '-m', '-O', '-Q', '-R', '-S', '-W', '-w', '-B'])
    for (let i = start + 1; i < args.length; i++) {
        const a = args[i]
        if (a.startsWith('-') && a.length > 1) {
            const flag = a.slice(0, 2)
            const inline = a.length > 2 ? a.slice(2) : undefined
            if (withValue.has(flag)) {
                const value = inline ?? args[++i]
                if (flag === '-p') {
                    port = validPort(parseInt(value, 10))
                } else if (flag === '-l') {
                    user = value
                } else if (flag === '-i') {
                    keyFile = value
                } else if (flag === '-J') {
                    jumpHost = value
                }
            }
            continue
        }
        destination = a
        break
    }
    if (!destination) {
        return null
    }
    const url = /^ssh:\/\/(?:([^@/]+)@)?([^:/]+)(?::(\d+))?/.exec(destination)
    if (url) {
        return { host: url[2], user: user ?? url[1], port: port ?? validPort(parseInt(url[3], 10)), keyFile, jumpHost }
    }
    const { user: destUser, host } = splitUserHost(destination)
    return { host, user: user ?? destUser, port, keyFile, jumpHost }
}

export function importWindowsTerminal (text: string): ImportResult {
    const result = emptyResult()
    const settings = JSON.parse(stripJsonComments(text))
    const list: any[] = Array.isArray(settings?.profiles) ? settings.profiles : settings?.profiles?.list ?? []
    for (const p of list) {
        const name = typeof p?.name === 'string' ? p.name : 'SSH'
        if (typeof p?.commandline !== 'string' || !/\bssh(\.exe)?\b/i.test(p.commandline)) {
            continue
        }
        const ssh = parseSshCommand(p.commandline)
        if (!ssh) {
            result.skipped.push({ name, reason: 'could not read the ssh command line' })
            continue
        }
        result.sessions.push({ name, folder: [], type: 'ssh', ...ssh, port: ssh.port ?? 22 })
    }
    return result
}

// ------------------------------------------------------------------------- CSV

/** RFC 4180-style rows (quotes, doubled quotes, commas or semicolons) */
export function parseCsv (text: string, strict = false): string[][] {
    const firstLine = text.split(/\r?\n/, 1)[0] ?? ''
    const sep = (firstLine.match(/;/g)?.length ?? 0) > (firstLine.match(/,/g)?.length ?? 0) ? ';' : ','
    const rows: string[][] = []
    let row: string[] = []
    let field = ''
    let quoted = false
    let closed = false
    for (let i = 0; i < text.length; i++) {
        const ch = text[i]
        if (strict && closed && ![sep,'\n','\r'].includes(ch)) { throw Error('Unexpected data after quoted field') }
        closed = false
        if (quoted) {
            if (ch === '"' && text[i + 1] === '"') {
                field += '"'
                i++
            } else if (ch === '"') {
                quoted = false
                closed = true
            } else {
                field += ch
            }
        } else if (ch === '"') {
            if (strict && field) { throw Error('Unexpected quote in field') }
            quoted = true
        } else if (ch === sep) {
            row.push(field)
            field = ''
        } else if (ch === '\n' || ch === '\r') {
            if (ch === '\r' && text[i + 1] === '\n') {
                i++
            }
            row.push(field)
            field = ''
            if (row.some(f => f.trim())) {
                rows.push(row)
            }
            row = []
        } else {
            field += ch
        }
    }
    if (strict && quoted) { throw Error('Unterminated quoted field') }
    row.push(field)
    if (row.some(f => f.trim())) {
        rows.push(row)
    }
    return rows
}

const CSV_COLUMNS: Record<string, string[]> = {
    name: ['name', 'session', 'label', 'title'],
    host: ['host', 'hostname', 'address', 'ip', 'server'],
    port: ['port'],
    user: ['user', 'username', 'login'],
    type: ['type', 'protocol'],
    folder: ['folder', 'group', 'path', 'directory'],
    key: ['key', 'keyfile', 'identity', 'privatekey'],
}

export function importCsv (text: string): ImportResult {
    const result = emptyResult()
    const [header, ...rows] = parseCsv(text) as [string[]|undefined, ...string[][]]
    if (!header) {
        return result
    }
    const index: Partial<Record<string, number>> = {}
    header.forEach((h, i) => {
        const name = h.trim().toLowerCase().replace(/[\s_-]/g, '')
        for (const [column, aliases] of Object.entries(CSV_COLUMNS)) {
            if (aliases.includes(name) && index[column] === undefined) {
                index[column] = i
            }
        }
    })
    if (index.host === undefined) {
        throw new Error('The CSV needs a "host" column')
    }
    for (const row of rows) {
        const cell = (c: string) => {
            const i = index[c]
            return i !== undefined ? (row[i] as string|undefined)?.trim() ?? '' : ''
        }
        const host = cell('host')
        const name = cell('name') || host
        const typeText = cell('type').toLowerCase() || 'ssh'
        const type = (['ssh', 'telnet', 'serial', 'rdp', 'vnc'].includes(typeText) ? typeText : typeText === 'raw' ? 'socket' : null) as ImportedType|null
        if (!type) {
            result.skipped.push({ name, reason: `${typeText} sessions are not supported` })
            continue
        }
        if (!host) {
            result.skipped.push({ name, reason: 'no host name' })
            continue
        }
        const folder = cell('folder').split(/[\\/]/).map(x => x.trim()).filter(Boolean)
        if (type === 'serial') {
            result.sessions.push({ name, folder, type, serialPort: host, baudRate: parseInt(cell('port'), 10) || 9600 })
            continue
        }
        result.sessions.push({
            name, folder, type, host,
            port: validPort(parseInt(cell('port'), 10)) ?? DEFAULT_PORTS[type],
            user: cell('user') || undefined,
            keyFile: cell('key') || undefined,
        })
    }
    return result
}
