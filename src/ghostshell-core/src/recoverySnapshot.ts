import type { RecoveryToken } from './api/tabRecovery'

/** Plain recovery stores references only. Titles, environment, cwd and provider state can contain secrets. */
export function recoveryMetadata (token: RecoveryToken|null): RecoveryToken|null {
    if (!token || token.profile?.ephemeral || typeof token.type !== 'string') {
        return null
    }
    if (token.type === 'app:split-tab') {
        if (!Array.isArray(token.children)) {
            return null
        }
        const children: RecoveryToken[] = []
        const ratios: number[] = []
        token.children.forEach((child, index) => {
            const entry = recoveryMetadata(child)
            if (entry) {
                children.push(entry)
                const ratio = token.ratios?.[index]
                ratios.push(Number.isFinite(ratio) && ratio > 0 ? ratio : 1)
            }
        })
        const total = ratios.reduce((sum, value) => sum + value, 0)
        return children.length ? {
            type: token.type, orientation: token.orientation === 'v' ? 'v' : 'h', children,
            ratios: ratios.map(x => x / total), tabPinned: token.tabPinned === true,
        } : null
    }
    const id = token.profile?.id ?? token.profileId
    if (!/^app:[\w-]+-tab$/.test(token.type) || typeof id !== 'string' || !id.length) {
        return null
    }
    return { type: token.type, profileId: id, tabPinned: token.tabPinned === true }
}

export function layoutMetadata (tokens: RecoveryToken[]): RecoveryToken[] {
    return tokens.map(recoveryMetadata).filter((t): t is RecoveryToken => !!t)
}
