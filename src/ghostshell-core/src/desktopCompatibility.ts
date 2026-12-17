/** A compatibility module shares the entire desktop renderer. Keep local
 * profile use available, and fail closed on missing permission responses. */
export function compatibilitySensitive (profile: any): boolean {
    const p = profile?.options
    return !profile || profile.type !== 'local' || (profile.id != null && (typeof profile.id !== 'string' || profile.id.startsWith('gs-team:'))) ||
        !!profile.inventory || profile.environment === 'prod' || !!profile.managed || !!profile.privileged ||
        !!p?.admin || !!p?.runAsAdministrator || !!p?.privileged || !!p?.managed || p?.environment === 'prod'
}

export function desktopProfileAllowed (profile: unknown, compatibility: () => unknown): boolean {
    if (!compatibilitySensitive(profile)) { return true }
    try { return compatibility() === false } catch { return false }
}
