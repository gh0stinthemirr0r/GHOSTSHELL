export interface ChangeDevice {
    id: string
    name: string
    resource?: string
    initialMode?: string
    readonly mode?: string
    assertCurrent? (): void
    /** Throws if the connection has been replaced. */
    command (command: string): Promise<string>
}

export interface ChangeEntry {
    time: string
    device: string
    deviceId: string
    resource: string
    phase: 'precheck' | 'change' | 'postcheck'
    command: string
    state: 'pending' | 'accepted' | 'failed' | 'unknown'
    output: string
}

export const DEVICE_ERROR = /^\s*(?:%\s*(?:invalid|incomplete|ambiguous|error|failed|authorization)|error:|syntax error|commit failed)/im

export function maintenanceWindow (start: string, end: string) {
    if (!start && !end) { return { label: 'No maintenance window specified', check: () => {} } }
    const from = Date.parse(start), until = Date.parse(end)
    if (!Number.isFinite(from) || !Number.isFinite(until) || from >= until) { throw new Error('Enter a maintenance start and a later end, or clear both.') }
    return {
        label: new Date(from).toISOString() + ' – ' + new Date(until).toISOString(),
        check: (now = Date.now()) => {
            if (now < from || now >= until) { throw new Error('Outside the reviewed maintenance window. Inspect the device before continuing.') }
        },
    }
}

export function changeOutcome (id: string, entries: readonly ChangeEntry[], complete: boolean, timed: boolean): string {
    const steps = entries.filter(e => e.deviceId === id)
    if (steps.some(s => s.state === 'unknown')) { return 'Unknown · reconcile manually' }
    if (steps.some(s => s.state === 'failed')) { return 'Failed · inspect the device' }
    if (!steps.some(s => s.phase === 'change')) { return complete ? 'Skipped' : 'Awaiting change' }
    const last = steps[steps.length - 1]
    if (last.state === 'accepted' && (timed ? last.phase === 'change' && last.command === 'exit' : last.phase === 'postcheck')) {
        return 'Confirmed by postcheck'
    }
    return 'Submitted · confirmation outstanding'
}

export function precheckReview (entries: readonly ChangeEntry[], check: string): string {
    const responses = entries.filter(e => e.phase === 'precheck' && e.command === check)
    if (!responses.length) { return 'No precheck response' }
    const latest = responses[responses.length - 1].output
    const lines = latest.split(/\r?\n/)
    const baseline = responses[0].output.split(/\r?\n/)
    const index = Array.from({ length: Math.max(lines.length, baseline.length) }).findIndex((_, i) => lines[i] !== baseline[i])
    const diff = responses.length === 1 ? 'Canary precheck' : index === -1 ? 'Matches the canary precheck' :
        'First difference from canary at line ' + (index + 1) + '\n− ' + (baseline[index] ?? '(absent)').slice(0, 256) +
        '\n+ ' + (lines[index] ?? '(absent)').slice(0, 256)
    return diff + '\n' + latest.slice(0, 1024) + (latest.length > 1024 ? '\n[Excerpt · see the record for complete output]' : '')
}

/** Build the exact Junos commands displayed in the review and sent to the CLI. */
export function confirmedCommands (commands: readonly string[], check: string, minutes: number, ticket: string) {
    if (!Number.isInteger(minutes) || minutes < 2 || minutes > 30 || !/^[a-zA-Z0-9._-]{1,64}$/.test(ticket) ||
        commands.some(c => !/^(?:set|delete) [^\x00-\x1f\x7f]+$/.test(c) || /[;|]/.test(c))) {
        throw new Error('Confirmed mode requires set/delete statements, a simple ticket ID and a 2–30 minute window')
    }
    return { edit: 'configure private', activate: `commit confirmed ${minutes} comment "${ticket}"`, check: 'run ' + check, confirm: 'commit check', exit: 'exit' }
}

/** Sends each operator-approved command once. Callers retain the run when a response is lost. */
export async function runChange (devices: readonly ChangeDevice[], commands: readonly string[], check: string, expected: string,
    entries: ChangeEntry[], proceed: (device: ChangeDevice) => Promise<boolean>, confirmed?: { minutes: number, ticket: string },
    onStep?: (entry: ChangeEntry) => void|Promise<void>, beforeStep?: (entry: ChangeEntry) => Promise<void>,
    postReview?: (device: ChangeDevice, deadline?: number) => Promise<boolean>): Promise<boolean> {
    if (!devices.length || new Set(devices.map(d => d.id)).size !== devices.length || !commands.length || !expected.trim() || !/^show [a-zA-Z0-9.:/ _-]+$/i.test(check)) {
        throw new Error('Choose distinct devices, a change, a single read-only show check and the expected output')
    }
    if (entries.length) { throw new Error('Reconcile the previous run before starting a new one') }
    const frozen = [...devices]
    const lines = [...commands]
    const timed = confirmed && confirmedCommands(lines, check, confirmed.minutes, confirmed.ticket)
    if (timed && frozen.some(d => d.initialMode !== 'operational')) { throw new Error('Confirmed mode requires an operational Junos prompt on every device') }
    if (frozen.some(d => d.initialMode && !['privileged','operational'].includes(d.initialMode))) {
        throw new Error('Start at an IOS privileged or Junos operational prompt so prechecks and postchecks run in the intended mode')
    }
    if (lines.some(line => !line.trim() || /[^\x20-\x7e]/.test(line))) { throw new Error('Each change command must be a printable CLI line') }
    for (const target of frozen) { target.assertCurrent?.() }
    async function step (device: ChangeDevice, phase: ChangeEntry['phase'], command: string, accepts?: (output: string) => boolean, deadline?: number): Promise<boolean> {
        const entry: ChangeEntry = { time: new Date().toISOString(), device: device.name, deviceId: device.id, resource: device.resource || device.id, phase, command, state: 'pending', output: '' }
        entries.push(entry)
        if (beforeStep) { await beforeStep(entry) }
        try {
            if (deadline !== undefined && Date.now() >= deadline) { throw new Error('Confirmation deadline reached. Verify rollback.') }
            entry.output = await device.command(command)
            const failed = DEVICE_ERROR.test(entry.output) || (accepts ? !accepts(entry.output) : phase !== 'change' && !entry.output.includes(expected))
            entry.state = failed ? 'failed' : 'accepted'
        } catch (error) {
            entry.state = 'unknown'
            entry.output = String(error)
        }
        await onStep?.(entry)
        return entry.state === 'accepted'
    }
    async function assessment (device: ChangeDevice, deadline?: number): Promise<boolean> {
        if (!postReview) { return true }
        const entry: ChangeEntry = { time: new Date().toISOString(), device: device.name, deviceId: device.id,
            resource: device.resource || device.id, phase: 'postcheck', command: '[service validation]', state: 'pending', output: '' }
        entries.push(entry)
        await beforeStep?.(entry)
        try {
            const approved = await postReview(device, deadline)
            entry.state = approved && (deadline === undefined || Date.now() < deadline) ? 'accepted' : 'failed'
            entry.output = entry.state === 'accepted' ? 'Approved' : 'Required evidence missing, failed or declined.'
        } catch (error) {
            entry.state = 'unknown'
            entry.output = String(error)
            throw error
        } finally { await onStep?.(entry) }
        return entry.state === 'accepted'
    }
    for (const device of frozen) {
        if (!await step(device, 'precheck', check) || !await proceed(device)) { return false }
        if (device === frozen[0]) { for (const target of frozen) { target.assertCurrent?.() } }
        else { device.assertCurrent?.() }
        if (timed) {
            const noPending = (output: string) => /^\s*0\s+\d{4}-\d\d-\d\d/m.test(output) && !/rollback in|revert in/i.test(output)
            if (!await step(device, 'precheck', 'show system commit', noPending) ||
                !await step(device, 'change', timed.edit) || device.mode !== 'configuration') { return false }
        }
        for (const command of lines) {
            if (!await step(device, 'change', command)) { return false }
        }
        if (timed && confirmed) {
            const deadline = Date.now() + confirmed.minutes * 60000
            if (!await step(device, 'change', timed.activate, out => /commit complete/i.test(out) && /rolled back in/i.test(out)) ||
                !await step(device, 'postcheck', timed.check) || !await assessment(device, deadline - 30000)) { return false }
            // Verify the actual pending commit still belongs to this operator ticket before confirming it.
            const pending = (out: string) => {
                const latest = out.split(/^\s*1\s+\d{4}-\d\d-\d\d/m)[0]
                return /^\s*0\s+\d{4}-\d\d-\d\d/m.test(latest) && /rollback in/i.test(latest) &&
                    latest.split(/\r?\n/).some(line => line.trim().replace(/^comment:\s*/i,'') === confirmed.ticket) && Date.now() < deadline - 30000
            }
            if (!await step(device, 'postcheck', 'run show system commit detail', pending) ||
                !await step(device, 'change', timed.confirm, out => /configuration check succeeds/i.test(out), deadline - 30000) ||
                !await step(device, 'change', timed.exit)) { return false }
            continue
        }
        if (device.mode && device.mode !== device.initialMode) {
            entries.push({ time: new Date().toISOString(), device: device.name, deviceId: device.id, resource: device.resource || device.id,
                phase: 'postcheck', command: check, state: 'failed', output: 'Check withheld. The change did not return to the reviewed operational prompt.' })
            return false
        }
        if (!await step(device, 'postcheck', check) || !await assessment(device)) { return false }
    }
    return true
}
