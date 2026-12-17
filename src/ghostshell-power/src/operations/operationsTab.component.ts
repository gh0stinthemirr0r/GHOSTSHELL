import { Procedure, Check, sampleProcedure, readProcedure, checkEvidence, canApprove, reviewCard } from './checklist'
import { protocolNames, protocolSteps, reviewProtocol } from './protocolGuides'
import { Event, ObservationSet, parseObservations, exampleRows, eventFields, packetLinks, timeline, flowReview, trends, topology } from './observations'
import { createHandoffSalt, handoffPreview, HandoffSelection, verifyAttachment } from './handoff'
import { compareDrift, driftSummary } from './drift'
import { reviewPackets, PacketReview } from './packetReview'
import { IncidentStore, IncidentCase } from './incidentStore'
import { createHash } from 'crypto'
import { fieldPacks, fieldPreview, fleetCoverage, fleetRoute, fleetTarget, comparePaths, offlineReport, assertSameService } from './fieldChecks'
import { parseField, FieldRow } from './fieldParsers'
import { previewInput, assertReviewed, freezeTargets } from '../reviewTargets'
import { Component, Injector, Input } from '@angular/core'
import { BaseTabComponent, ConfigService, GhostVault, PlatformService, ProfilesService, TeamCatalogService, TeamCatalogContent, VaultService, connectionResource, requireManagedAccess, reportManagedOutcome } from 'ghostshell-core'
import type { BaseTerminalTabComponent } from 'ghostshell-terminal'
import { PowerService } from '../power.service'
import { Asset, fetchInventory, importInventory, mergeInventory } from './inventory'
import { ChangeEntry, confirmedCommands, runChange, DEVICE_ERROR, changeOutcome, maintenanceWindow, precheckReview } from './changeRun'
import { bindDevice, deviceCommands, deviceRows } from './deviceCli'
import { caseReceipt, configurationDiff, describePcap } from './caseEvidence'
import { saveSealed } from './evidence'
import { investigate, execProbe, explainPath, PathObservation, PathOptions, pathMatrix, PathMatrixRow } from './pathInvestigation'
import { captureLinux } from './remoteCapture'
import { contextualCommand } from './contextProbe'
import { decryptLog } from '../logging/logSealer'
import { TimedReplay, reviewFrames } from '../logging/timedReplay'

@Component({ templateUrl: './operationsTab.component.pug', styleUrls: ['./operationsTab.component.scss'] })
export class OperationsTabComponent extends BaseTabComponent {
    @Input() lookup = ''
    @Input() contextTenant = ''
    @Input() contextVrf = ''
    @Input() contextAsset = ''
    @Input() contextSession: BaseTerminalTabComponent<any>['session'] = null
    view = 'Inventory'
    readonly views = ['Inventory', 'Devices', 'Change', 'Path', 'Analysis', 'Cryptography', 'Evidence', 'Field']
    readonly inventoryExample = JSON.stringify({ version: 1, source: 'lab', devices: [{ id: 'r1', tenant: 'blue', name: 'edge', address: '192.0.2.10' }] }, null, 2)
    readonly packNames = Object.keys(fieldPacks)
    pack = 'EOS'
    packCheck = 'interfaces'
    packAddress = ''
    packText = ''
    caseNotes = ''
    fieldRows: FieldRow[] = []
    fieldFilter = ''
    readonly offlineExample = JSON.stringify([{ vantage: 'VPN', destination: 'app.example.org', port: 443, test: 'Route', status: 'observed',
        time: '2026-12-16T16:00:00Z', elapsedMs: 25, peer: '192.0.2.3', source: '192.0.2.20', interface: 'tun0', vrf: 'blue', nextHop: '192.0.2.1',
        output: '192.0.2.3 via 192.0.2.1 dev tun0 src 192.0.2.20' }], null, 2)
    offline = ''
    receiptPreview = ''
    get packPreview (): string { return fieldPreview(this.pack, this.packCheck, this.packAddress) }
    parseOutput (): void {
        this.fieldRows = parseField(this.pack, this.packCheck, this.packText)
        this.fieldFilter = ''
    }
    get filteredRows (): FieldRow[] {
        const query = this.fieldFilter.trim().toLowerCase()
        return this.fieldRows.filter(r => !query || [r.subject, r.value, r.detail].some(v => v.toLowerCase().includes(query)))
    }
    get fleet () {
        const { observations, exceptions } = this.config.store.power.operations
        return fleetCoverage(this.config.store.profiles, observations, exceptions)
    }
    async attachReport (): Promise<void> {
        await this.task(async () => {
            requireManagedAccess('record', 'workstation', this.ticket)
            const imported = offlineReport(this.offline)
            const ticket = this.ticket || this.pathResults.find(r => r.ticket)?.ticket
            const tenant = this.contextTenant || this.pathResults.find(r => r.tenant)?.tenant
            for (const row of imported) {
                if ((row.ticket && ticket && row.ticket !== ticket) || (row.tenant && tenant && row.tenant !== tenant)) {
                    throw new Error('Ticket or tenant differs. Start a separate case.')
                }
                row.ticket ||= ticket || undefined
                row.tenant ||= tenant || undefined
            }
            const combined = [...this.pathResults, ...imported]
            if (combined.length > 512) { throw new Error('Save the case and start a new investigation') }
            assertSameService(combined)
            this.pathResults = combined.sort((a, b) => Date.parse(a.time) - Date.parse(b.time))
            this.offline = ''
            this.refreshPath()
            if (this.checkpointEnabled) { await this.persistCase() }
        })
    }

    endpoint = ''
    token = ''
    ticket = ''
    family: keyof typeof deviceCommands = 'IOS XE'
    @Input() selected: BaseTerminalTabComponent<any> | null = null
    second: BaseTerminalTabComponent<any> | null = null
    probe: keyof typeof deviceCommands['IOS XE'] = 'Interfaces'
    readonly probes = Object.keys(deviceCommands['IOS XE'])
    commands = ''
    confirmed = false
    confirmedMinutes = 5
    check = ''
    expected = ''
    entries: ChangeEntry[] = []
    maintenanceStart = ''
    maintenanceEnd = ''
    runContext: { name: string, id: string, window: string, timed: boolean }[] = []
    readonly outcome = changeOutcome
    destination = ''
    port = 443
    tls = true
    vrf = ''
    pathResults: PathObservation[] = []
    pathSummary: string[] = []
    attempts: PathMatrixRow[] = []
    peerMode: PathOptions['peers'] = 'auto'
    rounds = 1
    pathAbort: AbortController|null = null

    private refreshPath (): void {
        this.attempts = pathMatrix(this.pathResults)
        this.pathSummary = this.pathResults.length ? [comparePaths(this.pathResults), ...explainPath(this.pathResults, this.pathResults[0].destination || 'the reported endpoint')] : []
    }
    trackEvent (index: number): number { return index }
    caseFilter = ''
    caseLimit = 100
    get caseEvents () {
        const filter = this.caseFilter.trim().toLowerCase()
        return [
            ...this.snapshots.map(s => ({ time: s.time, label: s.device + ' · ' + s.command, text: s.raw })),
            ...this.pathResults.map(s => ({ time: s.time, label: s.vantage + ' · ' + s.test, text: s.output })),
            ...this.attachments.map(s => ({ time: s.time, label: s.name, text: s.sha256 })),
            ...this.entries.map(s => ({ time: s.time, label: s.device + ' · ' + s.phase + ' · ' + s.state, text: s.command + '\n' + s.output })),
            ...this.analyses.map(s => ({ time: s.time, label: s.kind, text: s.text, reload: s.kind === 'Event source' && s.resource === 'workstation' })),
        ].filter(row => !filter || row.label.toLowerCase().includes(filter) || row.time.includes(filter))
            .sort((a,b) => Date.parse(b.time) - Date.parse(a.time)).slice(0,this.caseLimit)
    }
    continueCase (): void {
        if (!this.busy && !this.locked && !this.needsReview && !this.entries.length) {
            this.reviewing = false
        }
    }
    pathEvidenceKind = 'Firewall rule hits'
    pathEvidence = ''
    captureInterface = ''
    captureIP = ''
    capturePort = 443
    captureSeconds = 10
    captureBytes = 1048576
    captureStop: AbortController | null = null
    bastion: BaseTerminalTabComponent<any> | null = null
    result = ''
    lastCapture = ''
    lastCaptureTime = ''
    attachments: { resource: string, device: string, time: string, name: string, sha256: string, frames: number, first: string|null, last: string|null }[] = []
    lastCaptureDevice = ''
    lastCaptureResource = ''
    lastCaptureCommand = ''
    busy = false
    error = ''
    catalog: TeamCatalogContent|null = null
    teamProbe = ''
    replaySpeed = 1
    replayReveal = false
    replayText = ''
    replayStatus = ''
    replayActive = false
    private replay = new TimedReplay()
    exceptionOwner = ''
    exceptionUntil = ''
    private request = new AbortController()

    constructor (injector: Injector, private power: PowerService, public config: ConfigService, private profiles: ProfilesService,
        private platform: PlatformService, private vault: VaultService, private teamCatalog: TeamCatalogService) {
        super(injector)
        this.setTitle('Network operations')
        this.icon = 'fas fa-network-wired'
        this.endpoint = this.config.store.power.operations.endpoint || ''
        const preset = this.config.store.power.operations.preset
        this.view = preset === 'noc' ? 'Devices' : preset === 'response' ? 'Evidence' : preset === 'field' ? 'Field' : 'Inventory'
        this.catalog = teamCatalog.getCurrent()
        this.destroyed$.subscribe(() => this.clearOnLock())
        this.subscribeUntilDestroyed(vault.locked$, () => this.clearOnLock())
    }

    readonly protocolNames = protocolNames
    readonly protocolSteps = protocolSteps
    protocolName = 'DNS'
    protocolInputs: Record<string,string> = {}
    get protocolGuide () { return reviewProtocol(this.protocolName, this.protocolInputs) }

    observed?: ObservationSet
    inputText = ''
    flowIndex = 0
    period = 120
    baseline = ''
    candidate = ''
    drift = ''
    sample = exampleRows
    fieldNames = eventFields
    handoff: HandoffSelection = {}
    handoffSalt = ''
    handoffText = ''
    attachmentHash = ''
    packets?: PacketReview
    packetQuery = ''
    eventFilter = ''
    outline: ReturnType<typeof timeline> = []
    health: ReturnType<typeof trends> = []
    links: ReturnType<typeof topology> = []
    outbound: Event[] = []
    get selectedPackets () {
        const anchor = this.outbound.find(r => r.index === this.flowIndex)
        if (!anchor || !this.observed || !this.packets || !this.flow) { return [] }
        return packetLinks(this.observed.rows,anchor,this.period,this.packets.flows)
    }

    async pinSelection (): Promise<void> {
        if (this.busy || this.locked || this.reviewing) { return }
        const tab = this.selected
        if (!tab?.session?.open || !tab.profile || !this.terminals.includes(tab) ||
            (this.contextSession && tab.session !== this.contextSession)) {
            this.error = 'Select a current terminal.'
            return
        }
        try {
            const resource = connectionResource(tab.profile)
            requireManagedAccess('record',resource,this.ticket)
            const text = tab.frontend?.getSelection()
            if (!text?.trim()) { throw new Error('Select text in the terminal, then return to Devices.') }
            await this.pinAnalysis('Terminal selection · ' + previewInput(this.nameOf(tab)).replace(/\n/g,' ').slice(0,200),text,resource)
        } catch (e) { if (!this.locked) { this.error = e.message } }
    }

    restoreSource (text: string): void {
        if (this.busy || this.locked || this.reviewing || this.inputText) { return }
        this.discardPreview()
        this.inputText = text
        this.view = 'Analysis'
    }

    intendedLines = ''
    get packetFlows () {
        const filter = this.packetQuery.trim().toLowerCase()
        return (this.packets?.flows || []).filter(row => !filter || [row.interface,row.source,row.destination,row.protocol,
            row.sourcePort,row.destinationPort,row.vlan].some(f => String(f).toLowerCase().includes(filter))).slice(0,150)
    }
    get visibleEvents () {
        const query = this.eventFilter.trim().toLowerCase()
        return this.outline.filter(row => !query || Object.values(row.raw).some(v => v.toLowerCase().includes(query))).slice(0,200)
    }
    get flow () {
        const anchor = this.outbound.find(r => r.index === this.flowIndex)
        return this.observed && anchor && Number.isInteger(this.period) && this.period >= 1 && this.period <= 3600 ?
            flowReview(this.observed.rows,anchor,this.period) : null
    }

    resetAnalysis (): void {
        this.protocolInputs = {}
        this.intendedLines = this.inputText = this.eventFilter = this.baseline = this.candidate = this.drift = ''
        this.handoffSalt = this.handoffText = this.attachmentHash = this.packetQuery = ''
        this.packets = this.observed = undefined
        this.outbound = []
        this.outline = []
        this.health = []
        this.links = []
        this.handoff = {}
    }

    discardPreview (): void {
        this.observed = undefined
        this.outline = []
        this.outbound = []
        this.health = []
        this.links = []
    }

    async parseEvents (fromFile = false): Promise<void> {
        await this.task(async () => {
            requireManagedAccess('record','workstation',this.ticket)
            if (fromFile) {
                const [file] = await this.platform.startUpload({ multiple:false })
                this.active()
                if (!file) { return }
                if (file.getSize() > 1048576) { throw new Error('Use a file up to 1 MiB') }
                const bytes = await file.readAll()
                this.active()
                this.inputText = Buffer.from(bytes).toString('utf8')
            }
            this.discardPreview()
            const report = parseObservations(this.inputText)
            this.outbound = report.rows.filter(r => ['firewall','nat'].includes(r.kind))
            this.flowIndex = this.outbound[0]?.index || 0
            this.outline = timeline(report.rows)
            this.health = trends(report.rows)
            this.links = topology(report.rows)
            this.observed = report
        })
    }

    async pinAnalysis (kind: string, text: string, resource = 'workstation'): Promise<void> {
        await this.task(async () => {
            if (this.reviewing || !text.trim() || text.length > 1048576) { throw new Error('Select up to 1 MiB of reviewed evidence') }
            requireManagedAccess('record', resource, this.ticket)
            if (this.analyses.length >= 512) { throw new Error('Start another case to retain more evidence') }
            this.analyses.push({ kind, resource, text, time: new Date().toISOString() })
            if (this.checkpointEnabled) { await this.persistCase(); this.active() }
            this.result = 'Pinned to Evidence' + (this.checkpointEnabled ? ' · checkpoint saved' : ' · in memory only')
        })
    }

    async reviewDrift (): Promise<void> {
        this.drift = ''
        await this.task(async () => {
            requireManagedAccess('record','workstation',this.ticket)
            this.drift = driftSummary(compareDrift(this.baseline,this.candidate),this.intendedLines)
        })
    }

    async previewBrief (): Promise<void> {
        await this.task(async () => {
            this.authorizeCaseExport()
            this.handoffText = ''
            this.handoffSalt ||= createHandoffSalt()
            this.handoffText = handoffPreview(this.currentCase(),this.handoffSalt,this.handoff)
        })
    }

    async checkAttachment (): Promise<void> {
        await this.task(async () => {
            const [file] = await this.platform.startUpload({ multiple: false })
            this.active()
            if (!file) { return }
            if (file.getSize() > 64 * 1024 * 1024) { throw new Error('Select an original up to 64 MiB') }
            const bytes = new Uint8Array(await file.readAll())
            try {
                this.active()
                const match = verifyAttachment(bytes, this.attachmentHash.trim())
                this.result = match ? 'SHA-256 matches. Check the signer of the source receipt.' : 'SHA-256 mismatch or invalid digest.'
            } finally { bytes.fill(0) }
        })
    }

    async exportBrief (format: 'ticket'|'siem'): Promise<void> {
        await this.task(async () => {
            this.authorizeCaseExport()
            if (!this.handoffText || this.handoffText !== handoffPreview(this.currentCase(),this.handoffSalt,this.handoff)) {
                throw new Error('Refresh the handoff preview before sharing')
            }
            const payload = JSON.stringify({format:'ghostshell-case-v1',created:new Date().toISOString(),handoff:this.handoffText})
            if (payload.length > 14000) { throw new Error('Shorten the brief for review') }
            const decision = await this.platform.showMessageBox({ type:'warning', message:'Share the reviewed handoff?',
                detail:format === 'ticket' ? this.handoffText : payload, buttons:['Save locally','Cancel'], defaultId:1, cancelId:1 })
            this.active()
            if (decision.response !== 0) { return }
            const data = format === 'ticket' ? JSON.parse(payload).handoff :
                JSON.stringify({payload,signature:await this.vault.signCaseEvidence(Buffer.from(payload))}) + '\n'
            this.active()
            const bytes = Buffer.from(data)
            const target = await this.platform.startDownload(format === 'ticket' ? 'handoff.txt' : 'case-events.ndjson',0o600,bytes.length)
            if (!target) { return }
            try {
                this.active()
                this.authorizeCaseExport()
                await target.write(bytes)
            } finally { target.close() }
        })
    }

    procedureText = ''
    procedureSource = ''
    procedureExample = sampleProcedure
    checkEvidence = checkEvidence
    canApprove = canApprove
    card: ReturnType<typeof reviewCard>|null = null
    countdown = ''
    private resolveCard?: (value: boolean) => void
    private clock?: ReturnType<typeof setInterval>

    selectProcedure (name: string): void {
        this.procedureSource = name
        this.procedureText = name ? this.teamCatalog.getCurrent()?.runbooks.find(b => b.name === name)?.text || '' : ''
    }

    finishReview (approve = false): void {
        if (approve && (!this.card || !canApprove(this.card))) { return }
        clearInterval(this.clock)
        this.countdown = ''
        this.resolveCard?.(approve)
        this.resolveCard = undefined
        this.card = null
    }

    private async reviewStep (plan: Procedure, phase: Check['phase'], device: string, resource: string, until?: number): Promise<boolean> {
        this.active()
        const end = this.maintenanceEnd ? Date.parse(this.maintenanceEnd) : Infinity
        const deadline = Math.min(until ?? Infinity, end)
        const card = reviewCard(plan,phase,device,Number.isFinite(deadline) ? deadline : undefined)
        this.card = card
        const decision = await new Promise<boolean>(resolve => {
            this.resolveCard = resolve
            if (card.deadline) {
                const tick = () => {
                    const remaining = deadline - Date.now()
                    if (remaining <= 0) { this.finishReview(); return }
                    this.countdown = Math.ceil(remaining/1000) + ' seconds left for review'
                }
                this.clock = setInterval(tick,500)
                tick()
            }
        })
        this.active()
        const approved = decision && canApprove(card)
        this.analyses.push({ resource, kind: phase + ' · ' + (approved ? 'Approved' : 'Stopped'),
            time:new Date().toISOString(), text:JSON.stringify({ ...card, approved, outcomes:card.rows.map(r => checkEvidence(r.check,r.value,r.evidence)) },null,2) })
        if (this.checkpointEnabled) { await this.persistCase() }
        this.active()
        return approved
    }

    owner = ''
    nextAction = ''
    snapshots: IncidentCase['snapshots'] = []
    analyses: NonNullable<IncidentCase['analyses']> = []
    checkpointRevision: string|null = null
    checkpointStatus = ''
    checkpointEnabled = false
    checkpointList: {ticket: string, updated: string}[] = []
    reviewing = false

    private storage (): IncidentStore {
        const configPath = this.platform.getConfigPath()
        if (!configPath) { throw new Error('Local case storage unavailable') }
        return new IncidentStore(this.vault, configPath)
    }

    private currentCase (): IncidentCase {
        return { ticket: this.ticket, handoffSalt: this.handoffSalt || undefined, owner: this.owner, nextAction: this.nextAction, notes: this.caseNotes,
            entries: this.entries, review: this.runContext, snapshots: this.snapshots, path: this.pathResults,
            attachments: this.attachments, analyses: this.analyses }
    }

    private authorizeRecord (data: IncidentCase): void {
        const resources = new Set(['workstation'])
        for (const row of [...data.snapshots, ...data.entries, ...data.attachments, ...data.path, ...(data.analyses || [])]) {
            resources.add(row.resource || 'workstation')
        }
        for (const resource of resources) {
            const decision = requireManagedAccess('record', resource, data.ticket)
            if (decision.source !== 'local' && data.snapshots.some(s => !s.resource)) { throw new Error('This legacy snapshot lacks a resource binding') }
        }
    }

    private async persistCase (): Promise<void> {
        this.active()
        const data = this.currentCase()
        if (!data.ticket.trim()) { throw new Error('Enter a ticket to checkpoint the case') }
        this.authorizeRecord(data)
        const revision = await this.storage().save(data, this.checkpointRevision)
        this.active()
        this.checkpointRevision = revision
        this.checkpointStatus = 'Saved locally · ' + new Date().toLocaleTimeString()
    }

    async saveCase (): Promise<void> {
        await this.task(async () => {
            await this.vault.ensureUnlocked()
            this.active()
            this.handoffSalt ||= createHandoffSalt()
            await this.persistCase()
            this.active()
            this.checkpointEnabled = true
        })
    }

    async listCases (): Promise<void> {
        await this.task(async () => {
            await this.vault.ensureUnlocked()
            this.active()
            const rows = await this.storage().list()
            this.active()
            this.checkpointList = rows.filter(row => {
                try { requireManagedAccess('record', 'workstation', row.ticket); return true } catch { return false }
            })
            this.result = this.checkpointList.length ? '' : 'No local cases available.'
        })
    }

    async openCase (ticket?: string): Promise<void> {
        await this.task(async () => {
            if (this.needsReview || this.hasEvidence) { throw new Error('Review and close the current case before opening another.') }
            await this.vault.ensureUnlocked()
            this.active()
            const store = this.storage()
            let data: IncidentCase
            let revision: string|null = null
            if (ticket !== undefined) {
                requireManagedAccess('record', 'workstation', ticket)
                const row = await store.load(ticket)
                if (!row) { throw new Error('Checkpoint unavailable') }
                data = row.data
                revision = row.revision
            } else {
                const [file] = await this.platform.startUpload({ multiple: false })
                this.active()
                if (!file) { return }
                if (file.getSize() > 12 * 1024 * 1024) { throw new Error('Select a sealed case up to 12 MiB') }
                const bytes = await file.readAll()
                this.active()
                data = await store.importSealed(Buffer.from(bytes))
            }
            this.active()
            this.authorizeRecord(data)
            assertSameService(data.path)
            this.clearCase()
            this.handoffSalt = data.handoffSalt || ''
            this.ticket = data.ticket
            this.nextAction = data.nextAction
            this.owner = data.owner
            this.caseNotes = data.notes
            this.snapshots = data.snapshots
            this.analyses = data.analyses || []
            this.pathResults = data.path
            this.refreshPath()
            this.entries = data.entries
            this.runContext = data.review
            this.attachments = data.attachments
            this.checkpointRevision = revision
            this.needsReview = this.entries.some(e => e.state !== 'accepted' || e.phase === 'change')
            this.reviewing = true
            this.view = 'Evidence'
            this.result = 'Opened for review. No session was connected and no commands were sent.'
        })
    }

    get hasEvidence (): boolean {
        return !!(this.reviewing || this.entries.length || this.caseNotes || this.pathResults.length || this.snapshots.length ||
            this.analyses.length || this.owner || this.nextAction || this.attachments.length || this.commands || this.checkpointRevision ||
            this.inputText || this.procedureText || this.baseline || this.candidate || this.handoffText || this.offline || this.pathEvidence)
    }

    async closeCase (remove = false): Promise<void> {
        await this.task(async () => {
            if (this.needsReview) { throw new Error('Reconcile the change outcome before closing this case.') }
            if (this.entries.length) { throw new Error('Review the outcome in Change before closing this case.') }
            const decision = await this.platform.showMessageBox({
                type: 'warning', message: remove ? 'Delete the local encrypted checkpoint?' : 'Close the current case?',
                detail: 'Unsaved work will be cleared. Exported files are unaffected.',
                buttons: [remove ? 'Delete checkpoint' : 'Close case', 'Cancel'], defaultId: 1, cancelId: 1,
            })
            this.active()
            if (decision.response !== 0) { return }
            if (remove && this.checkpointRevision) {
                this.authorizeRecord(this.currentCase())
                await this.storage().remove(this.ticket, this.checkpointRevision)
                this.active()
            }
            this.clearCase()
        })
    }

    private clearCase (): void {
        this.finishReview()
        this.caseLimit = 100
        this.caseFilter = this.procedureText = this.procedureSource = ''
        this.stopReplay()
        this.resetAnalysis()
        this.checkpointEnabled = this.reviewing = false
        this.checkpointRevision = null
        this.checkpointStatus = this.owner = this.nextAction = ''
        this.snapshots = []
        this.analyses = []
        this.checkpointList = []
        this.token = this.offline = this.packText = this.caseNotes = this.receiptPreview = this.pathEvidence = ''
        this.result = this.error = this.fieldFilter = this.lookup = this.teamProbe = this.packAddress = ''
        this.ticket = this.commands = this.check = this.expected = this.maintenanceStart = this.maintenanceEnd = ''
        this.lastCapture = this.lastCaptureResource = this.lastCaptureTime = this.lastCaptureDevice = this.lastCaptureCommand = ''
        this.destination = this.vrf = this.captureIP = this.captureInterface = this.exceptionOwner = this.exceptionUntil = ''
        this.contextAsset = this.contextTenant = this.contextVrf = ''
        this.contextSession = this.selected = this.second = this.bastion = null
        this.confirmed = false
        this.entries = []
        this.runContext = []
        this.attempts = []
        this.pathResults = []
        this.pathSummary = []
        this.fieldRows = []
        this.attachments = []
    }

    locked = false
    needsReview = false
    private generation = 0

    clearOnLock (): void {
        this.locked = true
        this.generation++
        this.request.abort()
        this.pathAbort?.abort()
        this.captureStop?.abort()
        this.needsReview ||= this.entries.some(e => e.phase === 'change' || ['pending','unknown'].includes(e.state))
        this.clearCase()
        this.catalog = null
    }

    async resumeOperations (): Promise<void> {
        if (this.busy || !this.locked) { return }
        const generation = this.generation
        this.busy = true
        try {
            if (this.vault.isEnabled()) { await this.vault.ensureUnlocked() }
            if (generation !== this.generation || (this.vault.isEnabled() && !this.vault.isOpen())) { return }
            this.request = new AbortController()
            this.catalog = this.teamCatalog.getCurrent()
            this.view = 'Evidence'
            this.error = ''
            this.locked = false
        } catch { this.error = 'Unlock the vault to resume.' } finally { this.busy = false }
    }

    private active (): void {
        if (this.locked || this.request?.signal.aborted) { throw new Error('Operations were interrupted') }
    }

    async getRecoveryToken (): Promise<null> { return null }

    stopReplay (): void {
        this.replay.stop()
        this.replayActive = false
        this.replayText = ''
        this.replayStatus = ''
        this.replayReveal = false
    }

    async playRecording (): Promise<void> {
        await this.task(async () => {
            const reveal = this.replayReveal
            this.stopReplay()
            requireManagedAccess(reveal ? 'export' : 'record', 'recording-review', this.ticket)
            const file = (await this.platform.startUpload({ multiple: false }))[0]
            this.active()
            if (!file) { return }
            if (file.getSize() > 64 * 1024 * 1024) { throw new Error('Select a recording smaller than 64 MiB') }
            const source = await file.readAll()
            this.active()
            const log = await decryptLog(this.vault, Buffer.from(source).toString('utf8'))
            try {
                if (this.request.signal.aborted || !this.vault.isOpen()) { return }
                if (log.format.startsWith('ghostshell-incident')) { throw new Error('Open as an encrypted case') }
                const frames = reviewFrames(log, reveal)
                this.replayStatus = log.complete ? 'Verified final record.' : 'Incomplete recording. Displaying authenticated frames through the last valid record.'
                this.replayActive = true
                this.replay.play(frames, Number(this.replaySpeed), text => {
                    if (this.locked) { return }
                    this.replayText = (this.replayText + text).slice(-200000)
                }, () => { this.replayActive = false })
            } finally { log.data.fill(0) }
        })
    }

    ngOnInit (): void {
        if (this.contextAsset) { this.view = this.contextSession ? 'Devices' : 'Inventory' }
    }

    get commandPreview (): string {
        if (this.contextSession) { return contextualCommand(this.lookup, this.family, this.contextVrf) || '' }
        return this.teamProbe ? this.catalog?.probes.find(p => p.name === this.teamProbe && p.networkOS === this.family)?.command || '' : deviceCommands[this.family][this.probe]
    }

    inventoryAge (time: string): string {
        const days = Math.floor((Date.now() - Date.parse(time)) / 86400000)
        return Number.isFinite(days) && days >= 7 ? ` · stale (${days} days)` : ''
    }

    get terminals (): BaseTerminalTabComponent<any>[] {
        return this.power.targets('all').filter(t => t.session?.open && ['ssh','serial'].includes(t.profile?.type))
    }

    nameOf (t: BaseTerminalTabComponent<any>): string {
        const p = t.profile
        return [p?.name, p?.options.host || p?.options.port, p?.inventory?.tenant, p?.inventory?.site, p?.inventory?.vrf, p?.environment || p?.inventory?.environment].filter(Boolean).join(' · ')
    }

    get assets () {
        const query = this.lookup.trim().toLowerCase()
        return this.config.store.profiles.filter(p => {
            const a: Asset|undefined = p.inventory
            return a && (!this.contextTenant || a.tenant === this.contextTenant) && (!this.contextVrf || a.vrf === this.contextVrf) &&
                (!query || [p.name, a.name, a.address, a.site, a.tenant, a.vrf, a.role, a.peer].some(x => x?.toLowerCase().includes(query)))
        })
    }

    async task (callback: () => Promise<void>): Promise<void> {
        if (this.busy || this.locked) { return }
        this.busy = true
        this.error = ''
        try {
            await callback()
        } catch (e) {
            if (!this.locked) { this.error = String(e?.message ?? e) }
        } finally {
            this.busy = false
        }
    }

    async refreshInventory (fromFile = false): Promise<void> {
        await this.task(async () => {
            const token = this.token
            this.token = ''
            let inventory: { source: string, devices: Asset[] }
            if (fromFile) {
                const [file] = await this.platform.startUpload({ multiple: false })
                this.active()
                if (!file) { return }
                if (file.getSize() > 16 * 1024 * 1024) { throw new Error('Inventory file exceeds 16 MiB') }
                inventory = importInventory(Buffer.from(await file.readAll()).toString('utf8'))
            } else { inventory = await fetchInventory(this.endpoint.trim(), token, this.request.signal) }
            this.active()
            const result = await this.platform.showMessageBox({ type: 'warning', message: `Apply ${inventory.devices.length} devices from ${inventory.source}?`,
                detail: 'Existing local overrides are preserved. Devices missing from this source will be marked retired.',
                buttons: ['Update inventory', 'Cancel'], defaultId: 1, cancelId: 1 })
            this.active()
            if (result.response !== 0) { return }
            this.config.store.profiles = mergeInventory(this.config.store.profiles, inventory.source, inventory.devices)
            if (!fromFile) { this.config.store.power.operations.endpoint = inventory.source }
            await this.config.save()
            this.active()
            this.result = `Updated ${inventory.devices.length} inventory records`
        })
    }

    async connect (profile): Promise<void> {
        if (this.locked || profile.inventory.retired || !profile.options?.host) { return }
        await this.profiles.openNewTabForProfile(profile)
    }

    async collect (): Promise<void> {
        await this.task(async () => {
            if (!this.selected) { throw new Error('Select a connected device') }
            const device = bindDevice(this.selected, () => this.active())
            if (this.contextSession && this.contextSession !== this.selected.session) { throw new Error('The originating session changed. Select the value again.') }
            this.catalog = this.teamCatalog.getCurrent()
            const command = this.commandPreview
            if (!command || !/^show [a-zA-Z0-9.:/ _-]+$/.test(command)) { throw new Error('Select a current read-only device check') }
            const resource = connectionResource(this.selected.profile || {})
            const decision = requireManagedAccess('record', resource, this.ticket)
            const ticket = this.ticket
            const transport = this.selected.profile?.type || 'unknown'
            let raw: string
            try { raw = await device.command(command) } catch (err) {
                reportManagedOutcome(decision, 'record', resource, ticket, 'unknown', transport)
                throw err
            }
            this.active()
            const rejected = DEVICE_ERROR.test(raw)
            reportManagedOutcome(decision, 'record', resource, this.ticket, rejected ? 'failed' : 'accepted', transport)
            if (rejected) { throw new Error('The device rejected the diagnostic command') }
            const rows = this.teamProbe || this.contextSession ? [] : deviceRows(this.probe, raw)
            const diff = this.lastCaptureDevice === device.id && this.lastCaptureCommand === command && this.probe === 'Configuration'
                ? configurationDiff(this.lastCapture, raw) : []
            this.lastCaptureResource = resource
            this.lastCaptureTime = new Date().toISOString()
            this.lastCaptureDevice = device.id
            this.lastCaptureCommand = command
            this.lastCapture = raw
            this.snapshots ??= []
            this.snapshots.push({ resource, time: this.lastCaptureTime, device: device.id, command, raw })
            if (this.checkpointEnabled) { await this.persistCase(); this.active() }
            this.result = [device.name, this.lastCaptureTime, command, ...(diff.length ? ['Changed sections', ...diff] : []),
                ...(this.probe === 'Configuration' ? [] : [rows.length ? rows.join('\n') : 'No recognized rows']), 'Raw output', raw].join('\n\n')
        })
    }

    async run (): Promise<void> {
        await this.task(async () => {
            if (this.needsReview || this.reviewing) { throw new Error('Review the interrupted run before making a change') }
            if (!this.selected || !this.ticket.trim()) { throw new Error('Select the canary and enter the change ticket') }
            const window = maintenanceWindow(this.maintenanceStart, this.maintenanceEnd)
            const epoch = this.vault.lockEpoch
            const ticket = this.ticket
            const source = this.procedureSource, text = this.procedureText
            const plan = text.trim() || source ? readProcedure(text) : null
            const tabs = [this.selected, ...(this.second ? [this.second] : [])]
            const contexts = freezeTargets(tabs)
            let firstChange = true
            const guard = () => {
                if (this.request.signal.aborted || epoch !== this.vault.lockEpoch || this.ticket !== ticket) { throw new Error('Run context changed. Review the record.') }
                if (source && this.teamCatalog.getCurrent()?.runbooks.find(b => b.name === source)?.text !== text) {
                    throw new Error('The approved team checklist is no longer current.')
                }
                window.check()
                if (firstChange) {
                    for (const target of targets) {
                        target.assertCurrent()
                        requireManagedAccess('change', target.resource, ticket)
                    }
                    if (this.entries.some(e => e.phase === 'change')) { firstChange = false }
                }
            }
            const approvals = new Map<string, ReturnType<typeof requireManagedAccess>>()
            const targets = tabs.map((tab, index) => {
                const device = bindDevice(tab, guard)
                const asset = tab.profile?.inventory
                if (asset?.retired) { throw new Error('A selected device is retired. Review the inventory.') }
                const context = contexts[index].name + ' · ' + device.name.split(' · ').pop() +
                    ' · role ' + (asset?.role || 'unknown') + ' · HA peer ' + (asset?.peer || 'unknown')
                const resource = connectionResource(tab.profile || {})
                const send = device.command
                return Object.assign(device, { resource, context, transport: tab.profile?.type || 'unknown', command: async (line: string) => {
                    guard()
                    approvals.set(resource, requireManagedAccess('change', resource, ticket))
                    return send(line)
                } })
            })
            guard()
            if (new Set(targets.map(t => t.resource)).size !== targets.length) { throw new Error('Select distinct target resources') }
            const commands = this.commands.split(/\r?\n/).filter(line => line.trim())
            const check = this.check.trim(), expected = this.expected
            const confirmed = this.confirmed ? { minutes: Number(this.confirmedMinutes), ticket: this.ticket } : undefined
            const timed = confirmed && confirmedCommands(commands, check, confirmed.minutes, confirmed.ticket)
            const review = timed ? ['show system commit', timed.edit, ...commands, timed.activate, timed.check, 'run show system commit detail', timed.confirm, timed.exit] : commands
            this.runContext = targets.map(t => ({ name: t.context, id: t.id, window: window.label, timed: !!timed }))
            const completed = await runChange(targets, commands, check, expected, this.entries, async device => {
                guard()
                if (plan && !await this.reviewStep(plan, 'before', device.name, device.resource!)) { return false }
                guard()
                const detail = previewInput(['Run order\n' + targets.map(t => t.context).join('\n'), 'Maintenance · ' + window.label,
                    timed ? 'Junos timed rollback · inspect the device after any interruption.' : 'Manual recovery · inspect the device after any interruption.',
                    'Commands\n' + review.join('\n'), 'Verification · ' + check + '\nRequired output · ' + expected,
                    precheckReview(this.entries, check)].join('\n\n'))
                if (detail.length > 14000) { throw new Error('Change too large for the review dialog. Split the run into smaller changes.') }
                const answer = await this.platform.showMessageBox({ type: 'warning', message: previewInput('Apply ' + ticket + ' to ' + device.name + '?'), detail,
                    buttons: ['Apply to this device', 'Stop'], defaultId: 1, cancelId: 1 })
                if (this.request.signal.aborted || answer.response !== 0) { return false }
                requireManagedAccess('change', device.resource!, this.ticket)
                return true
            }, confirmed, async entry => {
                if (entry.command === '[service validation]') {
                    if (!this.locked && this.checkpointEnabled) { await this.persistCase() }
                    return
                }
                const decision = approvals.get(entry.resource)
                if (!decision || entry.state === 'pending') { return }
                approvals.delete(entry.resource)
                reportManagedOutcome(decision, 'change', entry.resource, ticket, entry.state, targets.find(t => t.resource === entry.resource)?.transport || 'unknown')
                if (!this.locked && this.checkpointEnabled) { await this.persistCase() }
            }, async () => {
                this.active()
                if (this.checkpointEnabled) { await this.persistCase(); this.active() }
            }, plan ? async (device, deadline) => {
                guard()
                const approved = await this.reviewStep(plan, 'after', device.name, device.resource!, deadline)
                guard()
                return approved
            } : undefined)
            this.active()
            this.result = completed ? 'All device checks passed' : 'Run halted. Review the device and the evidence before any retry.'
        })
    }

    async resetRun (): Promise<void> {
        if (this.busy || this.locked) { return }
        const generation = this.generation
        const answer = await this.platform.showMessageBox({ type: 'warning', message: 'Start a new change record?',
            detail: 'The case will keep these steps as reviewed evidence. Inspect each device with an unknown outcome before issuing another write.',
            buttons: ['I have reviewed the outcome', 'Keep record'], defaultId: 1, cancelId: 1 })
        if (!this.busy && generation === this.generation && answer.response === 0) {
            for (const resource of new Set(this.entries.map(e => e.resource))) {
                this.analyses.push({ resource, time: new Date().toISOString(), kind: 'Reconciled change record',
                    text: JSON.stringify(this.entries.filter(e => e.resource === resource)) })
            }
            this.needsReview = this.reviewing = false
            this.entries = []
            this.runContext = []
            this.result = this.commands = ''
            if (this.checkpointEnabled) { await this.task(() => this.persistCase()) }
        }
    }

    async observeFleet (): Promise<void> {
        await this.task(async () => {
            const observations = new Map<string, any>((this.config.store.power.operations.observations || []).map(row => [row.id, row]))
            for (const tab of this.terminals) {
                if (tab.profile?.type !== 'ssh' || !tab.profile?.id) { continue }
                const chain = (tab as any).connectionChain || []
                const id = fleetTarget(tab.profile)
                if (!chain[0]?.security) { continue }
                requireManagedAccess('record', connectionResource(tab.profile), this.ticket)
                const previous = observations.get(id)
                // The destination occupies index 0. A rekey on an old bastion must
                // never make its older destination path the latest fleet handshake.
                const currentTime = Date.parse(chain[0].security.observedAt)
                const previousTime = Date.parse(previous?.hops?.[0]?.handshake)
                if (chain[0].security.reported && Number.isFinite(previousTime) && Number.isFinite(currentTime) && currentTime < previousTime) { continue }
                observations.set(id, { id, name: this.nameOf(tab), route: fleetRoute(tab.profile),
                    port: chain[0].profile.options.port || 22, unsupported: !chain[0].security.reported,
                    observed: new Date().toISOString(), hops: chain.map((s, index) => ({
                    fingerprint: s.security?.fingerprint || null, certificateExpiry: s.security?.certificateExpiry || null,
                    identityChanged: Boolean(previous?.hops?.[index]?.host === s.profile.options.host && previous?.hops?.[index]?.fingerprint &&
                        s.security?.fingerprint && previous.hops[index].fingerprint !== s.security.fingerprint),
                    host: s.profile.options.host, exchange: s.security?.negotiated?.kex || 'unknown', signature: s.security?.negotiated?.hostKey || 'unknown',
                    exchangeState: s.security?.reported ? s.security.state : 'unknown', hostKey: s.security?.hostKeyType || 'unknown',
                    trust: s.security?.hostTrust || 'unknown', authentication: s.security?.userAuthentication || 'unknown',
                    handshake: s.security?.observedAt || null, cipher: s.security?.negotiated?.cipherClientToServer || 'unknown',
                    reverseCipher: s.security?.negotiated?.cipherServerToClient || 'unknown', externalProxy: Boolean(s.proxyCommandProgram),
                })) })
            }
            this.config.store.power.operations.observations = [...observations.values()]
            await this.config.save()
        })
    }

    async probePath (): Promise<void> {
        await this.task(async () => {
            const tab = this.bastion
            const ssh = (tab as any)?.sshSession?.ssh
            if ((tab as any)?.inputBlocked) { throw new Error('Reference pane is read-only') }
            if (tab && (!tab.session?.open || !ssh)) { throw new Error('Select a connected Linux SSH bastion') }
            requireManagedAccess('record', 'workstation', this.ticket)
            if (tab) { requireManagedAccess('record', connectionResource(tab.profile || {}), this.ticket) }
            const context = tab ? freezeTargets([tab])[0] : null
            const source = tab && context ? { name: 'Bastion · ' + this.nameOf(tab), command: (line: string) => {
                assertReviewed(context)
                if ((tab as any).inputBlocked || this.request.signal.aborted || (tab as any).sshSession?.ssh !== ssh) { throw new Error('Bastion context changed') }
                return execProbe(ssh, line, this.pathAbort?.signal)
            } } : null
            const host = this.destination.trim()
            const ticket = this.ticket
            const resource = tab && connectionResource(tab.profile!)
            if (this.pathResults.some(row => row.destination && (row.destination.toLowerCase() !== host.toLowerCase() || row.port !== Number(this.port)))) {
                throw new Error('Start a new case to investigate a different service.')
            }
            this.pathAbort = new AbortController()
            try {
                const results = await investigate(host, Number(this.port), this.tls, source, this.vrf.trim(), {
                    repeat: this.rounds, peers: this.peerMode, signal: this.pathAbort.signal, ticket,
                    tenant: this.contextTenant || tab?.profile?.inventory?.tenant || undefined,
                    guard: () => {
                        this.active()
                        if (this.ticket !== ticket) { throw new Error('Ticket changed') }
                        requireManagedAccess('record', 'workstation', ticket)
                        if (context && resource) { assertReviewed(context); requireManagedAccess('record', resource, ticket) }
                    },
                })
                this.active()
                if (context) { assertReviewed(context) }
                for (const row of results) { row.resource = row.vantage === 'Workstation' ? 'workstation' : resource || 'workstation' }
                const combined = [...this.pathResults, ...results]
                if (combined.length > 512) { throw new Error('Save this case and start another before collecting more observations') }
                assertSameService(combined)
                this.pathResults = combined
                this.refreshPath()
                this.pathEvidence = ''
                if (this.checkpointEnabled) { await this.persistCase() }
            } finally { this.pathAbort = null }
        })
    }

    async attachPathEvidence (): Promise<void> {
        await this.task(async () => {
            const tab = this.selected
            if (!tab?.profile || !this.pathResults.length || !this.pathEvidence.trim() || this.pathEvidence.length > 65536) {
                throw new Error('Select an evidence source and enter up to 64 KiB of device output after a path investigation')
            }
            const resource = connectionResource(tab.profile)
            const decision = requireManagedAccess('record', resource, this.ticket)
            const time = new Date().toISOString()
            this.pathResults.push({ vantage: this.nameOf(tab), resource, test: this.pathEvidenceKind + ' (operator supplied)',
                time, output: this.pathEvidence, status: 'observed' })
            this.pathEvidence = ''
            reportManagedOutcome(decision, 'record', resource, this.ticket, 'accepted', tab.profile.type)
            if (this.checkpointEnabled) { await this.persistCase() }
        })
    }

    async exportRaw (): Promise<void> {
        await this.task(async () => {
            this.authorizeCaseExport()
            await this.vault.ensureUnlocked()
            this.active()
            const bytes = await this.storage().seal(this.currentCase())
            this.active()
            const file = await this.platform.startDownload('network-case.json.gslog', 0o600, bytes.length)
            if (!file) { return }
            try {
                this.active()
                this.authorizeCaseExport()
                await file.write(bytes)
                this.active()
                this.result = 'Encrypted case saved'
            } finally { file.close() }
        })
    }

    async exportReceipt (): Promise<void> {
        await this.task(async () => {
            this.authorizeCaseExport()
            const snapshot = this.lastCaptureTime ? { device: this.lastCaptureDevice, time: this.lastCaptureTime, raw: this.lastCapture } : undefined
            const payload = JSON.stringify({ ...caseReceipt(this.ticket, this.entries, snapshot, this.attachments),
                ...(this.snapshots?.length ? { snapshots:this.snapshots.map(row => ({ device:row.device,time:row.time,sha256:createHash('sha256').update(row.raw).digest('hex') })) } : {}),
                analysis: (this.analyses || []).map(row => ({time:row.time,sha256:createHash('sha256').update(row.text).digest('hex')})),
                path: this.pathResults.map(row => ({ time: row.time, sha256: createHash('sha256').update(JSON.stringify(row)).digest('hex') })),
                ...(this.runContext?.length ? { reviewSha256: createHash('sha256').update(JSON.stringify(this.runContext)).digest('hex') } : {}),
                notesSha256: createHash('sha256').update(this.caseNotes || '').digest('hex') }, null, 2)
            this.receiptPreview = payload
            if (payload.length > 14000) { throw new Error('Receipt too large for full review. Save a sealed case instead.') }
            const epoch = this.vault.lockEpoch
            const decision = await this.platform.showMessageBox({ type: 'warning', message: 'Sign and export this exact receipt?',
                detail: payload, buttons: ['Sign and save', 'Cancel'], defaultId: 1, cancelId: 1 })
            if (decision.response !== 0 || this.vault.lockEpoch !== epoch) { return }
            this.authorizeCaseExport()
            const signature = await this.vault.signCaseEvidence(Buffer.from(payload))
            this.active()
            const bytes = Buffer.from(JSON.stringify({ payload, signature }, null, 2))
            const file = await this.platform.startDownload('change-receipt.json', 0o600, bytes.length)
            if (file) { try { if (epoch !== this.vault.lockEpoch) { throw new Error('Vault locked') }; this.authorizeCaseExport(); await file.write(bytes) } finally { file.close() } }
        })
    }

    async verifyReceipt (): Promise<void> {
        await this.task(async () => {
            this.result = ''
            const [file] = await this.platform.startUpload({ multiple: false })
            this.active()
            if (!file) { return }
            if (file.getSize() > 10 * 1024 * 1024) { throw new Error('Receipt is over 10 MiB') }
            const doc = JSON.parse(Buffer.from(await file.readAll()).toString('utf8'))
            this.active()
            if (typeof doc.payload !== 'string' || JSON.parse(doc.payload).format !== 'ghostshell-case-v1' || !VaultService.verifyCaseEvidence(Buffer.from(doc.payload), doc.signature)) {
                throw new Error('Invalid signed case receipt')
            }
            this.result = `Signature valid · signer ${GhostVault.fingerprint(doc.signature.signer)}\nCompare this fingerprint with a trusted identity.\n` + JSON.stringify(JSON.parse(doc.payload), null, 2)
        })
    }

    async importCapture (): Promise<void> {
        await this.task(async () => {
            requireManagedAccess('record', 'workstation', this.ticket)
            requireManagedAccess('export', 'workstation', this.ticket)
            const [file] = await this.platform.startUpload({ multiple: false })
            this.active()
            if (!file) { return }
            if (file.getSize() > 64 * 1024 * 1024) { throw new Error('Capture is over 64 MiB') }
            const bytes = Buffer.from(await file.readAll())
            try {
                this.active()
                const report = reviewPackets(bytes)
                this.packets = report
                this.packetQuery = ''
                const { sha256, frames, first, last } = report
                const filename = report.format === 'PCAPNG' ? 'capture.pcapng' : 'capture.pcap'
                if (await saveSealed(this.platform, this.vault, filename, bytes)) {
                    this.active()
                    this.attachments.push({ resource:'workstation',device:'workstation',time:new Date().toISOString(),name:file.getName(),sha256,frames,first,last })
                    if (this.checkpointEnabled) { await this.persistCase() }
                }
            } finally { bytes.fill(0) }
        })
    }

    async recordCapture (): Promise<void> {
        await this.task(async () => {
            const tab = this.bastion
            const ssh = (tab as any)?.sshSession?.ssh
            const session = tab?.session
            if (!tab || (tab as any).inputBlocked || !session?.open || !ssh) { throw new Error('Select a connected Linux capture host') }
            const id = connectionResource(tab.profile || {})
            requireManagedAccess('record', id, this.ticket)
            const options = { iface: this.captureInterface, peer: this.captureIP, port: Number(this.capturePort), seconds: Number(this.captureSeconds), bytes: Number(this.captureBytes) }
            const confirm = await this.platform.showMessageBox({ type: 'warning', message: `Capture on ${this.nameOf(tab)}?`,
                detail: `${options.iface} · TCP host ${options.peer} port ${options.port} · ${options.seconds} seconds · ${options.bytes} bytes`,
                buttons: ['Start capture', 'Cancel'], defaultId: 1, cancelId: 1 })
            if (confirm.response !== 0) { return }
            if ((tab as any).inputBlocked || session !== tab.session || !session.open || this.request.signal.aborted) { throw new Error('Capture host disconnected') }
            this.captureStop = new AbortController()
            try {
                const data = await captureLinux(ssh, options, this.captureStop.signal)
                this.active()
                const details = describePcap(data)
                this.result = JSON.stringify({ device: this.nameOf(tab), filter: options, ...details }, null, 2)
                if (!this.request.signal.aborted) {
                    requireManagedAccess('export', id, this.ticket)
                    if (await saveSealed(this.platform, this.vault, 'capture.pcap', data)) {
                        this.active()
                        this.attachments.push({ resource: id, device: this.nameOf(tab), time: new Date().toISOString(), name: 'capture.pcap', ...details })
                    }
                }
            } finally { this.captureStop = null }
        })
    }

    private authorizeCaseExport (): void {
        const devices = new Set(this.entries.map(e => e.resource))
        for (const row of [...(this.snapshots || []), ...(this.analyses || [])]) { devices.add(row.resource || 'workstation') }
        if (this.owner || this.nextAction || this.caseNotes || this.handoffText || !devices.size) { devices.add('workstation') }
        if (this.lastCaptureResource) { devices.add(this.lastCaptureResource) }
        for (const file of this.attachments) { devices.add(file.resource) }
        for (const row of this.pathResults) { devices.add(row.resource || 'workstation') }
        for (const id of devices) { requireManagedAccess('export', id, this.ticket) }
    }

    async saveException (id: string): Promise<void> {
        await this.task(async () => {
            const owner = this.exceptionOwner.trim(), expiry = new Date(this.exceptionUntil)
            if (!owner || !Number.isFinite(expiry.getTime()) || expiry <= new Date()) { throw new Error('Enter an owner and a future expiry') }
            this.config.store.power.operations.exceptions = { ...this.config.store.power.operations.exceptions, [id]: { owner, expiry: expiry.toISOString() } }
            await this.config.save()
        })
    }
}
