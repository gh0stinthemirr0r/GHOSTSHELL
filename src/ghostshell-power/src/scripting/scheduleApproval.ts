import { Permission } from './manifest'

/** Approvals belong to this computer. Imported/synced configuration has no authority to schedule code. */
export class ScheduleApproval {
    constructor (private storage: Pick<Storage, 'getItem'|'setItem'|'removeItem'>) {}

    private key (file: string): string { return 'ghostshell.script-approval.v1.' + file }

    matches (file: string, digest: string, permissions: Permission[]): boolean {
        try {
            const grant = JSON.parse(this.storage.getItem(this.key(file)) ?? 'null')
            return grant?.digest === digest && Array.isArray(grant.permissions) &&
                grant.permissions.length === permissions.length && permissions.every(p => grant.permissions.includes(p))
        } catch { return false }
    }

    set (file: string, digest: string, permissions: Permission[], enabled: boolean): void {
        const key = this.key(file)
        if (enabled) {
            this.storage.setItem(key, JSON.stringify({ digest, permissions }))
        } else {
            this.storage.removeItem(key)
        }
    }
}
