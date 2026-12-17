import { isIP } from 'net'

export interface FieldRow {
    subject: string
    value: string
    detail: string
}

const port = /^[\w.-]+(?:\/\d+)*(?:[.:@\w-]+)?$/
const mac = /^(?:[\da-f]{2}[:-]){5}[\da-f]{2}$|^[\da-f]{4}(?:\.[\da-f]{4}){2}$/i
const prefix = (s: string) => {
    const [ip, bits, extra] = s.split('/')
    return isIP(ip) === 4 && extra == null && /^\d{1,2}$/.test(bits) && Number(bits) <= 32
}

/** Parse only known row layouts. Never infer reachability or execute a transcript. */
export function parseField (platform: string, check: string, text: string): FieldRow[] {
    if (text.length > 65536 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(text)) { return [] }
    const rows: FieldRow[] = []
    const add = (subject: string, value: string, detail = '') => rows.push({ subject, value, detail })
    let current = '', macGateway = ''
    for (const raw of text.split(/\r?\n/)) {
        if (rows.length >= 1000) { break }
        const line = raw.trim()
        if (!line || line.length > 1024) { continue }
        const words = line.split(/\s+/)
        const [a, b, c, d, e, f] = words
        if (check === 'interfaces') {
            switch (platform) {
                case 'EOS':
                case 'NX-OS': {
                    const status = words.findIndex((w, i) => i > 0 && /^(?:connected|notconnect|disabled|err-disabled|inactive|sfpAbsent|xcvrAbsent)$/i.test(w) &&
                        /^(?:\d+|trunk|routed|unassigned|--|route)$/i.test(words[i + 1]))
                    if (/^(?:Et[h]?|Po|Ma|mgmt|Lo|Vl)\d[\d/.]*$/i.test(a) && status !== -1) {
                        add(a, words[status], 'VLAN / mode ' + words[status + 1])
                    }
                    break
                }
                case 'FortiOS': {
                    const field = /^==\s*\[\s*([\w.-]+)\s*\]$/.exec(line)
                    if (field) { current = field[1] }
                    if (current && /^status:\s*(?:up|down)$/i.test(line)) { add(current, line.split(':')[1].trim(), 'Reported status'); current = '' }
                    break
                }
                case 'PAN-OS':
                    if (/^(?:ethernet\d+\/\d+|ae\d+|ha\d+|management)$/i.test(a) && /^\d+$/.test(b) && /^(?:up|down)(?:\(|$)/i.test(c)) { add(a, c, 'ID ' + b) }
                    break
                case 'Linux':
                    if (port.test(a) && /^(?:UP|DOWN|LOWERLAYERDOWN|UNKNOWN|DORMANT|NOTPRESENT)$/.test(b)) { add(a, b, mac.test(c) ? c : '') }
                    break
                case 'macOS': {
                    // UP is an administrative flag. A physical link state needs its own status line.
                    if (/^[^\s]+:\s*flags=/.test(line)) {
                        current = /^([a-z][\w.-]*\d+):\s+flags=[a-f\d]+(?:<[^>]*>)?\s+mtu\s+\d+\b/i.exec(line)?.[1] || ''
                    } else if (current && /^status:\s+(active|inactive)$/.test(line)) {
                        add(current, b, 'Reported media status')
                        current = ''
                    }
                    break
                }
                case 'Windows': {
                    const index = words.findIndex((w, i) => i > 0 && /^(?:Up|Disconnected|Disabled|NotPresent|LowerLayerDown|Dormant|Unknown)$/i.test(w) && /^\d+$/.test(words[i - 1]))
                    if (index > 1) { add(words.slice(0, index - 1).join(' '), words[index], 'ifIndex ' + words[index - 1]) }
                    break
                }
            }
        } else if (check === 'peers') {
            switch (platform) {
                case 'EOS':
                    if (/^(?:Eth?|Ma|Po)\d[\d/.]*$/i.test(a) && b && c && /^\d+$/.test(d)) { add(a, b, c) }
                    break
                case 'NX-OS':
                    if (/^(?:Eth?|mgmt|Po)\d[\d/.]*$/i.test(b) && /^\d+$/.test(c) && e) { add(b, a, words[words.length - 1]) }
                    break
                case 'FortiOS':
                    if (isIP(a) && mac.test(c) && d && port.test(d)) { add(a, c, d) }
                    break
                case 'PAN-OS':
                    if (port.test(a) && isIP(b) && mac.test(c)) { add(b, c, a) }
                    break
                case 'Linux':
                    if (isIP(a) && b === 'dev' && c && d === 'lladdr' && mac.test(e)) { add(a, e, c + ' ' + (f || '')) }
                    else if (isIP(a) && b === 'dev' && /^(?:FAILED|INCOMPLETE)$/.test(d)) { add(a, d, c) }
                    break
                case 'macOS': {
                    const entry = /^\? \(([\d.]+)\) at (\(incomplete\)|(?:[\da-f]{1,2}:){5}[\da-f]{1,2}) on ([a-z][\w.-]*\d+)(?:\s|$)/i.exec(line)
                    if (entry && isIP(entry[1]) === 4) {
                        const address = entry[2] === '(incomplete)' ? 'INCOMPLETE' :
                            entry[2].toLowerCase().split(':').map(octet => octet.padStart(2,'0')).join(':')
                        add(entry[1], address, entry[3])
                    }
                    break
                }
                case 'Windows':
                    if (/^\d+$/.test(a) && isIP(b) && mac.test(c) && d) { add(b, c, 'ifIndex ' + a + ' · ' + d) }
                    break
            }
        } else if (check === 'route') {
            switch (platform) {
                case 'EOS':
                case 'NX-OS':
                case 'FortiOS': {
                    const network = words.map(w => w.replace(/,$/, '')).find(prefix)
                    if (network) { current = network }
                    if (!current) { break }
                    const gateway = line.match(/\bvia\s+([\d.]+)/)?.[1] ||
                        (platform === 'FortiOS' ? line.match(/^\*?\s*([\d.]+),\s+via\b/)?.[1] : undefined)
                    if (gateway && isIP(gateway) === 4) { add(current, gateway, line) }
                    else if (/directly connected/i.test(line)) { add(current, 'Direct', line) }
                    break
                }
                case 'PAN-OS':
                    if (prefix(a) && isIP(b) === 4 && /^\d+$/.test(c)) { add(a, b, words.slice(3).join(' ') + ' · metric ' + c) }
                    break
                case 'Linux': {
                    const device = words.indexOf('dev')
                    if (isIP(a) === 4 && device > 0 && words[device + 1] && (b === 'dev' || (b === 'via' && isIP(c) === 4))) {
                        add(a, b === 'dev' ? 'Direct' : c, words.slice(device).join(' '))
                    }
                    break
                }
                case 'macOS':
                    if (line.startsWith('route to:')) {
                        current = words.length === 3 && isIP(c) === 4 ? c : ''
                        macGateway = ''
                    } else if (current && a === 'gateway:') {
                        if (macGateway || words.length !== 2 || isIP(b) !== 4) { current = '' }
                        else { macGateway = b }
                    } else if (current && a === 'interface:') {
                        if (words.length === 2 && /^[a-z][\w.-]*\d+$/i.test(b)) {
                            add(current, macGateway || 'Gateway not reported', b)
                        }
                        current = ''
                    } else if (current && !/^(destination|mask):$/.test(a)) {
                        current = ''
                    }
                    break
                case 'Windows':
                    if (a === 'DestinationPrefix' && b === ':') { current = prefix(c || '') ? c : '' }
                    if (current && a === 'NextHop' && b === ':' && isIP(c) === 4) { add(current, c); current = '' }
                    break
            }
        }
    }
    return rows
}
