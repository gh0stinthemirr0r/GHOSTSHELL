/** Legacy profiles store SVG source. An SVG loaded as an img is rendered in the
 * browser's isolated image context (no active scripts or external resources).
 * Never insert that source into the document, even for local/imported profiles.
 */
export function profileIconImage (icon?: string): string|null {
    if (typeof icon !== 'string' || icon.length > 1024 * 1024 ||
        !/^\s*(?:<\?xml\s[^?]*\?>\s*)?<svg(?:\s|>)/i.test(icon) ||
        /<!DOCTYPE|<!ENTITY/i.test(icon)) {
        return null
    }
    try {
        return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(icon)
    } catch {
        return null
    }
}

export function profileIconClass (icon?: string): string {
    return typeof icon === 'string' && /^(?:fa|fas|far|fab|fal|fad) fa-[a-z0-9-]+$/.test(icon)
        ? icon : 'fas fa-terminal'
}
