import { PlatformService, VaultService } from 'ghostshell-core'
import { createLogSealer } from '../logging/logSealer'

/** Encrypt before opening any output file. The same verifier can read these files as encrypted logs. */
export async function saveSealed (platform: PlatformService, vault: VaultService, title: string, bytes: Buffer): Promise<boolean> {
    const epoch = vault.lockEpoch
    const sealer = await createLogSealer(vault, 'evidence')
    try {
        const chunks = [sealer.headerLine]
        for (let offset = 0; offset < bytes.length; offset += 65536) {
            chunks.push(sealer.seal(chunks.length - 1, bytes.subarray(offset, offset + 65536)))
        }
        chunks.push(sealer.end(chunks.length - 1))
        const sealed = Buffer.from(chunks.join('\n') + '\n')
        const name = title.replace(/[^a-z0-9_.-]/gi, '_').slice(0, 100) || 'evidence'
        const dest = await platform.startDownload(name + '.gslog', 0o600, sealed.length)
        if (!dest) { return false }
        try {
            if (epoch !== vault.lockEpoch || !vault.isOpen()) { throw new Error('Vault locked') }
            await dest.write(sealed)
        } finally { dest.close() }
        return true
    } finally {
        sealer.dispose()
    }
}
