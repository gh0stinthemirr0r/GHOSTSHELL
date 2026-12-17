/** Store each endpoint's bearer separately. A host change must never send the previous token elsewhere. */
export function syncEndpoint (host: string): string {
    const url = new URL(host)
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
        throw new Error('Config sync requires an HTTPS endpoint without embedded credentials, query or fragment')
    }
    return url.href.replace(/\/+$/, '')
}

export async function migrateSyncCredential (
    data: any, store: (host: string, token: string) => Promise<void>,
): Promise<boolean> {
    const sync = data?.configSync
    if (!sync || !Object.prototype.hasOwnProperty.call(sync, 'token')) {
        return false
    }
    if (typeof sync.token === 'string' && sync.token) {
        const host = syncEndpoint(sync.host)
        await store(host, sync.token)
        sync.credentialHost = host
    }
    delete sync.token
    return true
}
