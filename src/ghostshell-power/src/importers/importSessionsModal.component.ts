import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execFile } from 'child_process'
import { Component } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { ConfigService, NotificationsService, PlatformService, ProfilesService } from 'ghostshell-core'
import {
    ImportResult, ImportedSession, SkippedSession, importCsv, importMobaXterm, importPuttyRegistry, importSecureCrtFiles,
    importSecureCrtXml, importWindowsTerminal, importWinScpIni, importWinScpRegistry, sessionKey,
} from './sessionImporters'

interface Source {
    id: string
    name: string
    hint: string
    /** where the data comes from by default on this computer, if anywhere */
    detect?: () => string|null
    kind: 'folder' | 'file' | 'registry'
    registryKey?: string
}

interface PreviewRow {
    session: ImportedSession
    selected: boolean
    duplicate: boolean
    unsupported: string|null
}

const env = (name: string) => process.env[name] ?? ''

function firstExisting (candidates: string[]): string|null {
    return candidates.find(p => p && fs.existsSync(p)) ?? null
}

/** Read every .ini below a folder (SecureCRT keeps one file per session) */
async function readIniTree (root: string, limit = 20000): Promise<{ path: string, text: string }[]> {
    const out: { path: string, text: string }[] = []
    const walk = async (dir: string) => {
        for (const entry of await fs.promises.readdir(dir, { withFileTypes: true })) {
            if (out.length >= limit) {
                return
            }
            const full = path.join(dir, entry.name)
            if (entry.isDirectory()) {
                await walk(full)
            } else if (/\.ini$/i.test(entry.name)) {
                out.push({ path: path.relative(root, full), text: await fs.promises.readFile(full, 'utf-8') })
            }
        }
    }
    await walk(root)
    return out
}

/** Text of a file that may be UTF-16 (exports from Windows tools often are) */
function decodeText (data: Buffer): string {
    if (data[0] === 0xff && data[1] === 0xfe) {
        return data.subarray(2).toString('utf16le')
    }
    if (data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf) {
        return data.subarray(3).toString('utf-8')
    }
    return data.toString('utf-8')
}

/**
 * Import sessions from SecureCRT, MobaXterm, PuTTY, WinSCP, Windows Terminal or CSV
 * (F-309): preview, duplicate detection, folder preservation. Passwords are not imported.
 * @hidden
 */
@Component({
    templateUrl: './importSessionsModal.component.pug',
})
export class ImportSessionsModalComponent {
    sources: Source[] = [
        {
            id: 'securecrt',
            name: 'SecureCRT — session folder',
            hint: 'The Config\\Sessions folder (one .ini file per session).',
            kind: 'folder',
            detect: () => firstExisting([path.join(env('APPDATA'), 'VanDyke', 'Config', 'Sessions')]),
        },
        { id: 'securecrt-xml', name: 'SecureCRT — exported settings (XML)', hint: 'File → Export Settings in SecureCRT.', kind: 'file' },
        {
            id: 'mobaxterm',
            name: 'MobaXterm — sessions (.mxtsessions or MobaXterm.ini)',
            hint: 'Right-click "User sessions" → Export, or MobaXterm.ini.',
            kind: 'file',
            detect: () => firstExisting([
                path.join(os.homedir(), 'Documents', 'MobaXterm', 'MobaXterm.ini'),
                path.join(env('APPDATA'), 'MobaXterm', 'MobaXterm.ini'),
            ]),
        },
        {
            id: 'putty',
            name: 'PuTTY — saved sessions on this computer',
            hint: 'Read from the registry (HKCU\\Software\\SimonTatham\\PuTTY\\Sessions).',
            kind: 'registry',
            registryKey: 'HKCU\\Software\\SimonTatham\\PuTTY\\Sessions',
        },
        {
            id: 'winscp',
            name: 'WinSCP — saved sites on this computer',
            hint: 'Read from the registry; SFTP and SCP sites become SSH sessions.',
            kind: 'registry',
            registryKey: 'HKCU\\Software\\Martin Prikryl\\WinSCP 2\\Sessions',
        },
        {
            id: 'winscp-ini',
            name: 'WinSCP — WinSCP.ini',
            hint: 'For portable WinSCP or an exported configuration.',
            kind: 'file',
            detect: () => firstExisting([path.join(env('APPDATA'), 'WinSCP.ini')]),
        },
        {
            id: 'wt',
            name: 'Windows Terminal — SSH profiles',
            hint: 'Profiles whose command line runs ssh.',
            kind: 'file',
            detect: () => firstExisting([
                path.join(env('LOCALAPPDATA'), 'Packages', 'Microsoft.WindowsTerminal_8wekyb3d8bbwe', 'LocalState', 'settings.json'),
                path.join(env('LOCALAPPDATA'), 'Packages', 'Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe', 'LocalState', 'settings.json'),
                path.join(env('LOCALAPPDATA'), 'Microsoft', 'Windows Terminal', 'settings.json'),
            ]),
        },
        { id: 'csv', name: 'CSV file', hint: 'Columns: name, host, port, user, type (ssh, telnet, raw, serial, rdp, vnc), folder.', kind: 'file' },
    ]

    source = this.sources[0]
    location: string|null = null
    busy = false
    error: string|null = null
    rows: PreviewRow[] = []
    skipped: SkippedSession[] = []
    targetFolder = ''
    keepFolders = true
    loaded = false

    constructor (
        private modal: NgbActiveModal,
        private config: ConfigService,
        private profiles: ProfilesService,
        private platform: PlatformService,
        private notifications: NotificationsService,
    ) {
        this.selectSource(this.source)
    }

    get supportedTypes (): Set<string> {
        return new Set(this.profiles.getProviders().map(p => p.id))
    }

    selectSource (source: Source): void {
        this.source = source
        this.location = source.kind === 'registry' ? source.registryKey ?? null : source.detect?.() ?? null
        this.targetFolder = `Imported from ${source.name.split(' — ')[0]}`
        this.rows = []
        this.skipped = []
        this.error = null
        this.loaded = false
    }

    get selectedCount (): number {
        return this.rows.filter(r => r.selected).length
    }

    async choose (): Promise<void> {
        if (this.source.kind === 'folder') {
            const dir = await this.platform.pickDirectory()
            if (dir) {
                this.location = dir
                await this.load()
            }
            return
        }
        const transfers = await this.platform.startUpload({ multiple: false })
        if (!transfers.length) {
            return
        }
        this.location = transfers[0].getName()
        await this.load(decodeText(Buffer.from(await transfers[0].readAll())))
    }

    /** Read and parse the source; `text` is the content of a picked file */
    async load (text?: string): Promise<void> {
        this.busy = true
        this.error = null
        try {
            let result: ImportResult|null = null
            const s = this.source
            if (s.kind === 'registry') {
                const output = await new Promise<string>((resolve, reject) => {
                    execFile('reg', ['query', s.registryKey!, '/s'], { maxBuffer: 64 * 1024 * 1024, windowsHide: true }, (err, stdout) => {
                        // reg exits with 1 when the key does not exist
                        if (err && !stdout) {
                            reject(new Error(`Nothing saved at ${s.registryKey}`))
                        } else {
                            resolve(stdout)
                        }
                    })
                })
                result = s.id === 'putty' ? importPuttyRegistry(output) : importWinScpRegistry(output)
            } else if (s.kind === 'folder') {
                if (!this.location) {
                    throw new Error('Choose the SecureCRT Sessions folder')
                }
                result = importSecureCrtFiles(await readIniTree(this.location))
            } else {
                const content = text ?? (this.location ? decodeText(await fs.promises.readFile(this.location)) : null)
                if (content === null) {
                    throw new Error('Choose a file')
                }
                result = {
                    'securecrt-xml': importSecureCrtXml,
                    mobaxterm: importMobaXterm,
                    'winscp-ini': importWinScpIni,
                    wt: importWindowsTerminal,
                    csv: importCsv,
                }[s.id]!(content)
            }
            this.preview(result!)
        } catch (e) {
            this.error = e?.message ?? String(e)
            this.rows = []
        } finally {
            this.busy = false
        }
    }

    private preview (result: ImportResult): void {
        const existing = new Set((this.config.store.profiles as any[]).map(p => sessionKey({
            type: p.type,
            host: p.options?.host ?? p.options?.port,
            port: p.type === 'serial' ? undefined : p.options?.port,
            user: p.options?.user,
            serialPort: p.options?.port,
        })))
        const supported = this.supportedTypes
        this.rows = result.sessions.map(session => {
            const type = this.profileType(session)
            const unsupported = supported.has(type) ? null : `${session.type.toUpperCase()} sessions are not available in this build`
            const duplicate = existing.has(sessionKey({
                type,
                host: session.type === 'serial' ? session.serialPort : session.host,
                port: session.type === 'serial' ? undefined : session.port,
                user: session.user,
                serialPort: session.serialPort,
            }))
            return { session, duplicate, unsupported, selected: !duplicate && !unsupported }
        })
        this.skipped = result.skipped
        this.loaded = true
    }

    private profileType (session: ImportedSession): string {
        return session.type === 'socket' ? 'telnet' : session.type
    }

    selectAll (value: boolean): void {
        for (const row of this.rows) {
            row.selected = value && !row.unsupported
        }
    }

    describe (session: ImportedSession): string {
        if (session.type === 'serial') {
            return `${session.serialPort} @ ${session.baudRate}`
        }
        return `${session.user ? `${session.user}@` : ''}${session.host}${session.port ? `:${session.port}` : ''}`
    }

    /** Find or create a folder (profile group) by name under a parent */
    private async ensureGroup (name: string, parentGroupId?: string): Promise<string> {
        const existing = (this.config.store.groups as any[]).find(g => g.name === name && (g.parentGroupId ?? undefined) === parentGroupId)
        if (existing) {
            return existing.id
        }
        const group: any = { name }
        if (parentGroupId) {
            group.parentGroupId = parentGroupId
        }
        await this.profiles.newProfileGroup(group)
        return group.id
    }

    async import (): Promise<void> {
        const chosen = this.rows.filter(r => r.selected && !r.unsupported).map(r => r.session)
        if (!chosen.length) {
            return
        }
        this.busy = true
        try {
            const root = this.targetFolder.trim() ? await this.ensureGroup(this.targetFolder.trim()) : undefined
            const folderIds = new Map<string, string|undefined>()
            const folderFor = async (folder: string[]): Promise<string|undefined> => {
                if (!this.keepFolders || !folder.length) {
                    return root
                }
                const key = folder.join('/')
                if (!folderIds.has(key)) {
                    let parent = root
                    for (const part of folder) {
                        parent = await this.ensureGroup(part, parent)
                    }
                    folderIds.set(key, parent)
                }
                return folderIds.get(key)
            }
            for (const s of chosen) {
                const group = await folderFor(s.folder)
                const profile: any = { type: this.profileType(s), name: s.name, options: {} }
                if (group) {
                    profile.group = group
                }
                switch (s.type) {
                    case 'ssh':
                        profile.options = { host: s.host, port: s.port ?? 22, user: s.user, privateKeys: s.keyFile ? [s.keyFile] : [] }
                        break
                    case 'telnet':
                        profile.options = { host: s.host, port: s.port ?? 23, inputMode: 'readline', outputNewlines: 'crlf' }
                        break
                    case 'socket':
                        profile.options = { host: s.host, port: s.port }
                        break
                    case 'serial':
                        profile.options = { port: s.serialPort, baudrate: s.baudRate ?? 9600 }
                        break
                    default:
                        profile.options = { host: s.host, port: s.port, user: s.user }
                }
                await this.profiles.newProfile(profile)
            }
            await this.config.save()
            this.notifications.notice(`Imported ${chosen.length} session${chosen.length === 1 ? '' : 's'} from ${this.source.name.split(' — ')[0]}`)
            this.modal.close(chosen.length)
        } catch (e) {
            this.error = e?.message ?? String(e)
        } finally {
            this.busy = false
        }
    }

    cancel (): void {
        this.modal.dismiss()
    }
}
