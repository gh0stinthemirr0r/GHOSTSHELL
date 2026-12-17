import { execFile } from 'child_process'
import { promisify } from 'util'
import { createHash } from 'crypto'
import { createReadStream } from 'fs'
import { isAbsolute } from 'path'
import { isIP } from 'net'
import { managedPolicy, allowedGrant, type AccessPolicy } from '../../ghostshell-core/src/managedAccess'

/** The signed grant names an exact IP, SSH account and port. Reject a Vault
 * response for another target even when the issuing role permits multiple IPs. */
export function validateOTP (data: any, host: string, port: number, user: string): string {
    if (data?.key_type !== 'otp' || data.ip !== host || Number(data.port) !== port || data.username !== user ||
        typeof data.key !== 'string' || !data.key || data.key.length > 4096) {
        throw new Error('Broker returned an invalid or differently scoped SSH credential')
    }
    return data.key
}

function checkPolicy (resource: string): AccessPolicy {
    const policy = managedPolicy()
    if (!policy?.vault) { throw new Error('No SSH credential broker enrolled') }
    allowedGrant(policy, 'connect', resource)
    return policy
}

export async function brokerOTP (resource: string): Promise<string> {
    const policy = checkPolicy(resource)
    const cfg = policy.vault!
    const [protocol, , host, configuredPort, user] = JSON.parse(resource)
    const port = Number(configuredPort || 22)
    if (protocol !== 'ssh' || !isIP(host) || !Number.isInteger(port) || port < 1 || port > 65535 || typeof user !== 'string' || !user || user.startsWith('$')) {
        throw new Error('Brokered SSH requires an explicitly granted IP address and username')
    }
    const base = new URL(cfg.address)
    if (base.protocol !== 'https:' || base.username || base.password || base.pathname !== '/' || base.hash || base.search ||
        !isAbsolute(cfg.executable) || ![cfg.oidcMount, cfg.oidcRole, cfg.sshMount, cfg.sshRole].every(x => /^[\w-]+$/.test(x))) {
        throw new Error('Invalid broker configuration')
    }
    const hash = createHash('sha256')
    for await (const chunk of createReadStream(cfg.executable)) { hash.update(chunk) }
    if (hash.digest('hex') !== cfg.sha256) { throw new Error('Vault client digest differs from enrollment') }
    const env = { ...process.env }
    // Enforce the signed endpoint and interactive identity even on admin workstations with Vault CLI overrides.
    for (const key of Object.keys(env)) { if (key.toUpperCase().startsWith('VAULT_')) { delete env[key] } }
    try {
        const login = await promisify(execFile)(cfg.executable, ['login', '-address=' + base.origin, '-method=oidc',
            '-path=' + cfg.oidcMount, '-token-only', 'role=' + cfg.oidcRole], { windowsHide: true, timeout: 120000, env, maxBuffer: 65536 })
        const token = login.stdout.trim()
        if (!token || /\s/.test(token)) { throw new Error('Invalid OIDC response') }
        if (JSON.stringify(checkPolicy(resource)) !== JSON.stringify(policy)) { throw new Error('Policy changed') }
        const response = await fetch(new URL('/v1/' + cfg.sshMount + '/creds/' + cfg.sshRole, base), { method: 'POST', redirect: 'error',
            headers: { 'X-Vault-Token': token, 'Content-Type': 'application/json' }, body: JSON.stringify({ ip: host, username: user }),
            signal: AbortSignal.timeout(15000) })
        if (!response.ok) { throw new Error('Broker refused') }
        const document = await response.json()
        if (JSON.stringify(checkPolicy(resource)) !== JSON.stringify(policy)) { throw new Error('Policy changed') }
        return validateOTP(document.data, host, port, user)
    } catch {
        // Child process errors can include stdout, tokens and the remote response.
        throw new Error('Organization sign-in or short-lived SSH credential issuance failed')
    }
}
