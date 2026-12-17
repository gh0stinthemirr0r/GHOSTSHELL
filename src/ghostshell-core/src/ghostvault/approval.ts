import * as crypto from 'crypto'
import { canonicalJson } from './primitives'

/** A fresh proof approves a single operation with exactly these arguments. */
export function approvalIntent (op: string, fields: Record<string, any>): string {
    let args: any[]
    switch (op) {
        case 'kit': args = [fields.label]; break
        case 'escrow': args = [fields.recipientId, fields.label]; break
        case 'share': args = [fields.recipientId, fields.indices, fields.note]; break
        case 'drop': args = [fields.id, fields.passphrase ?? null]; break
        case 'rotate':
        case 'replace':
        case 'exportLegacy': args = [fields.passphrase]; break
        case 'signTeam': args = [fields.data]; break
        case 'backup': args = []; break
        default: throw new Error('Invalid vault request')
    }
    return crypto.createHash('sha256').update(canonicalJson([op, ...args])).digest('hex')
}
