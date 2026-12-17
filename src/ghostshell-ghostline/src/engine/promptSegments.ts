export const SEGMENTS = ['shell', 'path', 'git', 'kube', 'venv', 'duration', 'failure'] as const
export type Segment = typeof SEGMENTS[number]
export function segmentOrder (raw: unknown): Segment[] {
    const names = typeof raw === 'string' ? raw.split(',') : []
    return [...new Set([...names.filter((n): n is Segment => SEGMENTS.some(key => key === n)), ...SEGMENTS])]
}

export function enabledSegments (p: any): Segment[] {
    return segmentOrder(p.order).filter(s => {
        if (s === 'git') { return p.gitStatus !== false }
        if (s === 'duration') { return p.duration !== false }
        if (s === 'kube' || s === 'venv') { return p[s] === true }
        return true
    })
}
