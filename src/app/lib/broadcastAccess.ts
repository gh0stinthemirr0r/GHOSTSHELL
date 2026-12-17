import { allowedGrant, managedPolicy } from '../../ghostshell-core/src/managedAccess'
import { recordManagedEvent } from './managedAudit'

/** One policy snapshot per input batch. Activation is audited by managed:authorize.
 * Rechecks record denials, without writing one audit event per keystroke and target. */
export function checkBroadcastAccess (resources: unknown, expectedScope: unknown): { scope: string|null } {
    if (!Array.isArray(resources) || !resources.length || resources.length > 1024 ||
        !(expectedScope === null || typeof expectedScope === 'string')) {
        throw new Error('Invalid broadcast authorization request')
    }
    for (const resource of resources) {
        if (typeof resource !== 'string' || !resource || resource.length > 8192) {
            throw new Error('Invalid broadcast target')
        }
    }
    let checking = resources[0]
    try {
        const policy = managedPolicy()
        const scope = policy ? JSON.stringify([policy.actor, policy.tenant, policy.issuer]) : null
        if (scope !== expectedScope) { throw new Error('Broadcast policy identity changed. Review the targets again.') }
        if (policy) {
            const now = Date.now()
            for (const resource of resources) {
                checking = resource
                allowedGrant(policy, 'change', resource, '', now)
            }
        }
        return { scope }
    } catch (error) {
        try { recordManagedEvent('change', checking, 'denied') } catch { /* a broken policy or audit store must still deny input */ }
        throw error
    }
}
