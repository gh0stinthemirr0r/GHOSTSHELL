import { VaultEndpoint, VaultEndpointError } from '../../ghostshell-core/src/ghostvault/endpoint'
import { validVaultRequest } from './vaultTransport'

// No renderer, IPC module, file paths, network service or plugin loader in this entry point.
const parent = process.parentPort
if (!parent) { throw new Error('GhostVault must run as an Electron utility process') }

const endpoint = new VaultEndpoint(fraction => parent.postMessage({ kind: 'progress', fraction }))
const stop = () => {
    try { endpoint.lock() } finally { process.exit(1) }
}
process.on('uncaughtException', stop)
process.on('unhandledRejection', stop)
process.on('exit', () => endpoint.lock())
parent.on('message', async event => {
    const { id, request } = event.data ?? {}
    if (!Number.isSafeInteger(id) || !validVaultRequest(request)) {
        parent.postMessage({ id, ok: false, error: 'Invalid vault request' })
        return
    }
    try {
        const value = await endpoint.invoke(request)
        parent.postMessage({ id, ok: true, value })
    } catch (error) {
        parent.postMessage({ id, ok: false, error: error instanceof VaultEndpointError ? error.message : 'GhostVault operation failed' })
    }
})
