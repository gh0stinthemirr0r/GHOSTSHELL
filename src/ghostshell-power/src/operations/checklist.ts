import { createHash } from 'crypto'

export interface Check {
    name: string, phase: 'before'|'after', owner: string, expected?: string, min?: number, max?: number
}
export interface Procedure { version: 1, name: string, revision: number, checks: Check[] }
export const sampleProcedure = JSON.stringify({
    version: 1, name:'Service maintenance',revision:1,
    checks: [
        { phase:'before', name:'HA peers', owner:'Network', expected:'healthy' },
        { phase:'after', name:'Accepted routes', owner:'Routing', min:100, max:110 },
        { phase:'after', name:'Service reachable from both locations', owner:'Operations', expected:'yes' },
    ],
},null,2)

export function readProcedure (text: string): Procedure {
    const invalid = () => { throw new Error('Use a version 1 checklist, with an owner and an exact value or numeric range for each required check.') }
    if (text.length > 32768) { invalid() }
    const doc = JSON.parse(text)
    const label = (s: unknown) => typeof s === 'string' && s.length > 0 && s.length <= 120 && s.trim() === s &&
        !/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(s)
    if (!doc || doc.version !== 1 || !label(doc.name) || !Number.isSafeInteger(doc.revision) || doc.revision < 1 ||
        !Array.isArray(doc.checks) || doc.checks.length > 16 || Object.keys(doc).some(k => !['name','version','revision','checks'].includes(k))) { invalid() }
    for (const c of doc.checks) {
        if (!c || !label(c.name) || !label(c.owner) || !['before','after'].includes(c.phase) ||
            Object.keys(c).some(k => !['name','phase','owner','expected','min','max'].includes(k))) { invalid() }
        if (c.expected !== undefined ? !label(c.expected) || c.min !== undefined || c.max !== undefined :
            !Number.isFinite(c.min) || !Number.isFinite(c.max) || c.min > c.max) { invalid() }
    }
    for (const phase of ['before','after']) {
        const names = doc.checks.filter(c => c.phase === phase).map(c => c.name)
        if (!names.length || names.length !== new Set(names).size) { invalid() }
    }
    return doc
}

export function checkEvidence (check: Check, value: string, evidence: string): 'pass'|'fail'|'unknown' {
    if (!value.trim() || !evidence.trim() || evidence.length > 512 || value.length > 256) { return 'unknown' }
    if (check.expected !== undefined) { return check.expected === value.trim() ? 'pass' : 'fail' }
    if (!/^-?\d+(?:\.\d+)?$/.test(value.trim()) || !Number.isFinite(Number(value))) { return 'unknown' }
    return Number(value) >= check.min! && Number(value) <= check.max! ? 'pass' : 'fail'
}

export function reviewCard (procedure: Procedure, phase: Check['phase'], device: string, deadline?: number) {
    const rows = procedure.checks.filter(c => c.phase === phase).map(check => ({
        check, value:'', evidence:'', expected:check.expected ?? (check.min + ' … ' + check.max),
    }))
    return {
        name:procedure.name, revision:procedure.revision, phase, device, deadline, signoff:'', rows,
        sha256:createHash('sha256').update(JSON.stringify(procedure)).digest('hex'),
    }
}
export function canApprove (card: ReturnType<typeof reviewCard>, now = Date.now()): boolean {
    return !!card.signoff.trim() && card.signoff.length <= 120 && (!card.deadline || now < card.deadline) &&
        !!card.rows.length && card.rows.every(row => checkEvidence(row.check,row.value,row.evidence) === 'pass')
}
