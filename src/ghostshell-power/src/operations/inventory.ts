import { isIP } from 'net'
import type { PartialProfile, Profile } from 'ghostshell-core'

export type Asset = NonNullable<Profile['inventory']>
type SavedProfile = PartialProfile<Profile>

/** Only fields necessary for device identity enter the cache. Tokens and API records do not. */
function label (value: any): string {
    const text = typeof value === 'string' ? value : value?.name ?? value?.display ?? value?.value ?? ''
    return typeof text === 'string' ? text.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, 256) : ''
}

/** Offline exchange for any CMDB. IDs are scoped to the source and tenant.
 * The allowlist keeps credentials, proxy commands and executable profile fields out. */
export function importInventory (text: string): { source: string, devices: Asset[] } {
    const doc = JSON.parse(text)
    const idPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
    if (doc?.version !== 1 || typeof doc.source !== 'string' || !idPattern.test(doc.source) ||
        !Array.isArray(doc.devices) || doc.devices.length > 50000) { throw new Error('Expected version 1, a stable source name and a devices array') }
    const source = 'inventory:' + doc.source
    const seen = new Set<string>()
    const observed = new Date().toISOString()
    const devices = doc.devices.map(d => {
        if (!d || typeof d.id !== 'string' || !idPattern.test(d.id) || typeof d.tenant !== 'string' || !idPattern.test(d.tenant) ||
            typeof d.name !== 'string' || !label(d.name) || typeof d.address !== 'string' ||
            !(isIP(d.address) || /^(?=.{1,253}$)(?:[\w-]+\.)*[\w-]+$/.test(d.address))) {
            throw new Error('Each inventory device needs a stable ID, tenant, name and management address')
        }
        const id = source + '/devices/' + d.tenant + '/' + d.id
        if (seen.has(id)) { throw new Error('Duplicate device ID in tenant') }
        seen.add(id)
        return { id, observed, name: label(d.name), address: d.address, tenant: d.tenant, site: label(d.site), role: label(d.role),
            platform: label(d.platform), vrf: label(d.vrf), owner: label(d.owner), peer: label(d.peer), bastion: label(d.bastion),
            environment: ['prod','stage','dev'].includes(d.environment) ? d.environment : '', retired: false }
    })
    return { source, devices }
}

export async function fetchInventory (url: string, token: string, signal: AbortSignal, request = fetch): Promise<{ source: string, devices: Asset[] }> {
    const base = new URL(url)
    if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash) {
        throw new Error('Enter the HTTPS base URL of the NetBox installation')
    }
    const source = base.href.replace(/\/$/, '')
    const endpoint = new URL(source + '/api/dcim/devices/')
    let next: URL | null = new URL(endpoint.href + '?limit=200')
    const seen = new Set<string>()
    const identities = new Set<string>()
    const devices: Asset[] = []
    const observed = new Date().toISOString()
    while (next) {
        if (next.origin !== endpoint.origin || next.pathname !== endpoint.pathname || next.username || next.password || seen.has(next.href) || seen.size >= 1000) {
            throw new Error('Invalid NetBox pagination link')
        }
        seen.add(next.href)
        const response = await request(next.href, {
            method: 'GET', redirect: 'error', credentials: 'omit', referrerPolicy: 'no-referrer', signal,
            headers: token ? { Authorization: (token.startsWith('nbt_') ? 'Bearer ' : 'Token ') + token } : {},
        })
        if (!response.ok) { throw new Error(`NetBox returned HTTP ${response.status}`) }
        const page = await response.json()
        if (!Array.isArray(page.results)) { throw new Error('Invalid device list') }
        for (const record of page.results) {
            if (!Number.isSafeInteger(record?.id) || record.id < 1) { throw new Error('Invalid NetBox device ID') }
            const id = `${source}/api/dcim/devices/${record.id}/`
            if (identities.has(id)) { throw new Error('Repeated NetBox device ID. Refresh the inventory again.') }
            identities.add(id)
            const primary = record.primary_ip ?? record.primary_ip4 ?? record.primary_ip6 ?? record.oob_ip
            const address = label(primary?.address).split('/')[0]
            const fields = record.custom_fields ?? {}
            const env = label(fields.environment).toLowerCase()
            devices.push({
                id, name: label(record.name) || `Device ${record.id}`, address: isIP(address) ? address : '',
                tenant: label(record.tenant), site: label(record.site), role: label(record.role ?? record.device_role), platform: label(record.platform),
                vrf: label(primary?.vrf ?? fields.management_vrf), owner: label(fields.owner), peer: label(fields.ha_peer), bastion: label(fields.bastion),
                environment: ['prod', 'production'].includes(env) ? 'prod' : ['stage', 'staging'].includes(env) ? 'stage' : ['dev', 'lab', 'development'].includes(env) ? 'dev' : '',
                observed, retired: false,
            })
        }
        next = page.next ? new URL(page.next, endpoint) : null
    }
    return { source, devices }
}

/** Update inventory-owned values while preserving local aliases, host overrides and SSH settings. */
export function mergeInventory (profiles: SavedProfile[], source: string, devices: Asset[]): SavedProfile[] {
    const updated = new Map(devices.map(d => [d.id, d]))
    const prefix = source + (source.startsWith('inventory:') ? '/devices/' : '/api/dcim/devices/')
    const result = profiles.map(profile => {
        const previous = profile.inventory
        if (!previous?.id.startsWith(prefix)) { return profile }
        const asset = updated.get(previous.id)
        if (!asset) { return { ...profile, inventory: { ...previous, retired: true } } }
        updated.delete(asset.id)
        return {
            ...profile, name: profile.name === previous.name ? asset.name : profile.name, inventory: asset,
            options: { ...profile.options, host: profile.options?.host === previous.address ? asset.address : profile.options?.host },
        }
    })
    for (const asset of updated.values()) {
        result.push({ id: source.startsWith('inventory:') ? asset.id : 'netbox:' + asset.id, type: 'ssh', name: asset.name, options: { host: asset.address }, inventory: asset })
    }
    return result
}
