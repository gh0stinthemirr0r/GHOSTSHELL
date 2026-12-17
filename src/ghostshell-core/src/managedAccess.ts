import { verify, createPublicKey, createHash } from 'crypto'
import { canonicalJson } from './ghostvault/primitives'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFileSync } from 'child_process'

export interface AccessDecision {
    actor: string
    tenant: string
    source: string
    expires: string|null
    brokered?: boolean
}

interface Grant {
    action: string
    resource: string
    expires: string
    ticket?: string
}

export interface AccessPolicy {
    version: 1
    revision: number
    actor: string
    tenant: string
    issuer: string
    issued: string
    expires: string
    grants: Grant[]
    siemURL?: string
    vault?: { address: string, executable: string, sha256: string, oidcMount: string, oidcRole: string, sshMount: string, sshRole: string }
}

/** Exact signed bytes, scoped to this application, OS identity and grant lifetime. */
export function readAccessPolicy (envelope: string, root: string, actor: string, now = Date.now()): AccessPolicy {
    const { payload, signature } = JSON.parse(envelope)
    if (typeof payload !== 'string' || typeof signature !== 'string') { throw new Error('Invalid managed policy envelope') }
    const key = createPublicKey(root)
    if (key.asymmetricKeyType !== 'ed25519' || !verify(null, Buffer.from('ghostshell-access-v1\0' + payload), key, Buffer.from(signature, 'base64'))) {
        throw new Error('Invalid managed policy signature')
    }
    const p = JSON.parse(payload)
    if (p.version !== 1 || !Number.isSafeInteger(p.revision) || p.revision < 1 || p.actor !== actor || typeof p.issuer !== 'string' || !p.issuer || p.issuer === 'local' || typeof p.tenant !== 'string' || !p.tenant ||
        !(Date.parse(p.issued) <= now && now < Date.parse(p.expires)) || !Array.isArray(p.grants)) {
        throw new Error('Invalid, expired or differently scoped managed policy')
    }
    return p
}

export function allowedGrant (policy: AccessPolicy, action: string, resource: string, ticket = '', now = Date.now()): AccessDecision {
    const grant = policy.grants.find(g => g && g.action === action && g.resource === resource && (!g.ticket || g.ticket === ticket) &&
        now < Date.parse(g.expires) && now < Date.parse(policy.expires))
    if (!grant) { throw new Error(`Access denied by ${policy.issuer} for ${action} on ${resource}`) }
    return { actor: policy.actor, tenant: policy.tenant, source: policy.issuer, brokered: !!policy.vault, expires: new Date(Math.min(Date.parse(grant.expires), Date.parse(policy.expires))).toISOString() }
}

let principal: string
function osPrincipal (): string {
    if (!principal) {
        if (process.platform === 'win32') {
            const exe = path.join(process.env.SystemRoot!, 'System32', 'whoami.exe')
            const sid = execFileSync(exe, ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true }).match(/"(S-1-[\d-]+)"\s*$/i)
            if (!sid) { throw new Error('Cannot identify the Windows security principal') }
            principal = sid[1]
        } else { principal = String(os.userInfo().uid) }
    }
    return principal
}

/** Deployment pins the verification key in administrator-protected application resources.
 * A missing policy on an enrolled client denies use. The machine distributor owns the
 * monotonic revision floor and replaces the envelope atomically. */
export function managedPolicy (): AccessPolicy|null {
    const resources = (process as any).resourcesPath
    if (!resources) { return null }
    const root = path.join(resources, 'enterprise-root.pem')
    try { fs.statSync(root) } catch (error) {
        if (error.code === 'ENOENT') { return null }
        throw error
    }
    const policy = readAccessPolicy(fs.readFileSync(path.join(resources, 'enterprise-policy.json'), 'utf8'), fs.readFileSync(root, 'utf8'), osPrincipal())
    const floor = Number(fs.readFileSync(path.join(resources, 'enterprise-min-revision'), 'utf8').trim())
    if (!Number.isSafeInteger(floor) || floor < 1 || policy.revision < floor) { throw new Error('Managed policy revision rejected') }
    return policy
}

export function requireManagedAccess (action: string, resource: string, ticket = ''): AccessDecision {
    if ((process as any).type === 'renderer') {
        const result = require('electron').ipcRenderer.sendSync('managed:authorize', action, resource, ticket)
        if (!result?.decision) { throw new Error(result?.error || 'Managed policy unavailable') }
        return result.decision
    }
    const policy = managedPolicy()
    return policy ? allowedGrant(policy, action, resource, ticket) : { actor: os.userInfo().username, tenant: '', source: 'local', expires: null }
}

/** Bind authorization to the transport endpoint too. Profile names and inventory IDs can be edited locally. */
export function connectionResource (p: { type?: string, id?: string, options?: any }): string {
    const o = p.options || {}
    const resource = [p.type || '', p.id || '', String(o.host || o.address || ''), String(o.port ?? ''), String(o.user || '')]
    if (p.type === 'local') {
        resource.push(createHash('sha256').update(canonicalJson([o.command ?? '', o.args ?? [], o.env ?? {}, o.runAsAdministrator === true])).digest('hex'))
    } else if (p.type === 'rdp') {
        resource.push(JSON.stringify([o.domain || '', o.gateway || '', o.admin === true, o.redirectClipboard === true, o.redirectDrives === true]))
    } else if (p.type === 'serial' && o.adapterId) {
        resource.push(o.adapterId)
    } else if (p.type === 'vnc') {
        resource.push(JSON.stringify([o.viewOnly === true, o.clipboard === true]))
    }
    return JSON.stringify(resource)
}

/** Publish the observed result against the exact policy decision previously granted to this window. */
export function reportManagedOutcome (decision: AccessDecision, action: string, resource: string, ticket: string,
    result: 'accepted'|'failed'|'unknown', transport: string): void {
    if (decision.source === 'local') { return }
    const reply = require('electron').ipcRenderer.sendSync('managed:outcome', action, resource, ticket, result, transport)
    if (!reply?.saved) { throw new Error(reply?.error || 'Could not persist managed operation outcome') }
}
