import { isIP } from 'net'

export function contextualCommand (value: string, family: 'IOS XE'|'Junos', vrf = ''): string|null {
    if (value.includes('%')) { return null }
    if (vrf && !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/.test(vrf)) { return null }
    const ip = isIP(value)
    if (ip) {
        if (family === 'Junos') { return 'show route ' + (vrf ? `table ${vrf}.${ip === 6 ? 'inet6' : 'inet'}.0 ` : '') + value + ' exact' }
        return (ip === 6 ? 'show ipv6 route ' : 'show ip route ') + (vrf ? 'vrf ' + vrf + ' ' : '') + value
    }
    const mac = /^(?:[0-9a-f]{2}([:-]))(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}$|^[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}$/i
    if (mac.test(value)) {
        const hex = value.replace(/[:.-]/g, '').toLowerCase()
        return family === 'Junos' ? 'show ethernet-switching table ' + hex.match(/../g)!.join(':') :
            'show mac address-table address ' + hex.match(/..../g)!.join('.')
    }
    if (/^[a-z][a-z0-9-]{0,32}\d+(?:[/:.-]\d+){0,6}$/i.test(value)) {
        return 'show interfaces ' + value + (family === 'Junos' ? ' extensive' : '')
    }
    return null
}
