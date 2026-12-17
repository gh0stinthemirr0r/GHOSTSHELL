import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { createHash } from 'crypto'
import { Injectable } from '@angular/core'
import { NgbModal } from '@ng-bootstrap/ng-bootstrap'
import { Subject } from 'rxjs'
import {
    requireManagedAccess, AppService, ConfigService, NotificationsService, PlatformService, ProfilesService, PromptModalComponent, SelectorService, VaultService,
} from 'ghostshell-core'
import { PowerService } from '../power.service'
import { ButtonBarService } from '../buttons/buttonBar.service'
import { ScriptManifest, parseManifest, transformScript } from './manifest'
import { ScriptRun } from './scriptRun'
import { SAMPLE_SCRIPTS } from './samples'
import { ScheduleApproval } from './scheduleApproval'

export interface ScriptFile {
    file: string
    manifest: ScriptManifest
    digest: string
}

function digestOf (source: string): string {
    return createHash('sha256').update(source).digest('hex')
}

/** "~" in fs permissions means the home folder */
function expandHome (manifest: ScriptManifest): ScriptManifest {
    return {
        ...manifest,
        permissions: manifest.permissions.map(p => p.startsWith('fs:~') ? `fs:${path.join(os.homedir(), p.slice(4))}` as const : p),
    }
}

/**
 * Scripting (F-508): scripts are .js files in the scripts folder next to config.yaml, run in a
 * Web Worker with the `gs` API. Runs from the Scripts tab, the command palette, buttons and
 * schedules ("// @schedule every 30m", once enabled for the script).
 */
@Injectable({ providedIn: 'root' })
export class ScriptingService {
    readonly runs: ScriptRun[] = []
    readonly changed$ = new Subject<void>()
    private timers = new Map<string, ReturnType<typeof setInterval>>()
    private approvals = new ScheduleApproval(localStorage)

    constructor (
        private power: PowerService,
        private profiles: ProfilesService,
        private app: AppService,
        private vault: VaultService,
        private notifications: NotificationsService,
        private platform: PlatformService,
        private selector: SelectorService,
        private ngbModal: NgbModal,
        private config: ConfigService,
        buttons: ButtonBarService,
    ) {
        buttons.registerRunner('script', async name => {
            await this.runByName(name)
        })
        this.config.ready$.toPromise().then(() => {
            this.refreshSchedules()
            this.config.changed$.subscribe(() => this.refreshSchedules())
        })
    }

    get folder (): string {
        const configPath = this.platform.getConfigPath()
        return path.join(configPath ? path.dirname(configPath) : os.homedir(), 'scripts')
    }

    /** Create the folder with the sample scripts the first time */
    async ensureFolder (): Promise<void> {
        if (fs.existsSync(this.folder)) {
            return
        }
        await fs.promises.mkdir(this.folder, { recursive: true })
        for (const [name, source] of Object.entries(SAMPLE_SCRIPTS)) {
            await fs.promises.writeFile(path.join(this.folder, name), source, 'utf-8')
        }
    }

    async list (): Promise<ScriptFile[]> {
        await this.ensureFolder()
        const files = (await fs.promises.readdir(this.folder)).filter(f => /\.(js|mjs)$/i.test(f)).sort()
        const out: ScriptFile[] = []
        for (const f of files) {
            const file = path.join(this.folder, f)
            try {
                const source = await this.scriptSource(file)
                out.push({ file, manifest: expandHome(parseManifest(source, f.replace(/\.(js|mjs)$/i, ''))), digest: digestOf(source) })
            } catch {
                // unreadable file: skip
            }
        }
        return out
    }

    // Older installations seeded the factory backup to disk. Resolve that exact version to
    // the encrypted replacement on every execution, including schedules and direct file runs.
    private async scriptSource (file: string): Promise<string> {
        const source = await fs.promises.readFile(file, 'utf8')
        return path.resolve(file) === path.resolve(this.folder, 'cisco-backup.js') &&
            digestOf(source.replace(/\r\n/g, '\n')) === '3ab49f0e9fdc085aca19620bd7cefae4558b38f45ee2be31bf23d81aeb02bb41'
            ? SAMPLE_SCRIPTS['cisco-backup.js'] : source
    }

    private async askParams (manifest: ScriptManifest): Promise<Record<string, string>|null> {
        const values: Record<string, string> = {}
        for (const param of manifest.params) {
            const modal = this.ngbModal.open(PromptModalComponent)
            modal.componentInstance.prompt = `${manifest.name}: ${param.prompt}`
            modal.componentInstance.value = param.default
            const result = await modal.result.catch(() => null)
            if (typeof result?.value !== 'string') {
                return null
            }
            values[param.name] = result.value
        }
        return values
    }

    /** Run a script file; parameters are asked for unless given */
    async run (file: string, params?: Record<string, string>, scheduled = false): Promise<ScriptRun|null> {
        const source = await this.scriptSource(file)
        requireManagedAccess('script', digestOf(source))
        const manifest = expandHome(parseManifest(source, path.basename(file).replace(/\.(js|mjs)$/i, '')))
        if (scheduled && !this.isScheduled({ file, manifest, digest: digestOf(source) })) {
            clearInterval(this.timers.get(file))
            this.timers.delete(file)
            throw new Error('Script or permissions changed. Reload the Scripts tab and review the schedule.')
        }
        const defaults = Object.fromEntries(manifest.params.map(p => [p.name, p.default]))
        const values = params ? { ...defaults, ...params } : await this.askParams(manifest)
        if (!values) {
            return null
        }
        const run = new ScriptRun(file, manifest, transformScript(source), values, {
            power: this.power,
            profiles: this.profiles,
            app: this.app,
            vault: this.vault,
            notifications: this.notifications,
            platform: this.platform,
            selector: this.selector,
            ngbModal: this.ngbModal,
        })
        this.runs.unshift(run)
        if (this.runs.length > 30) {
            this.runs.splice(30).forEach(r => r.stop())
        }
        run.changed$.subscribe(() => this.changed$.next())
        run.finished.then(() => {
            if (run.state === 'failed') {
                const last = [...run.log].reverse().find(l => l.level === 'error')
                this.notifications.error(`Script "${manifest.name}" failed`, last?.text.split('\n')[0] ?? '')
            }
        })
        this.changed$.next()
        return run
    }

    async runByName (name: string): Promise<ScriptRun|null> {
        const script = (await this.list()).find(s => s.manifest.name === name || path.basename(s.file) === name || path.basename(s.file).replace(/\.(js|mjs)$/i, '') === name)
        if (!script) {
            throw new Error(`No script named "${name}" in ${this.folder}`)
        }
        return this.run(script.file)
    }

    // ------------------------------------------------------------- schedules

    isScheduled (script: ScriptFile): boolean {
        return this.approvals.matches(path.resolve(script.file), script.digest, script.manifest.permissions)
    }

    async setScheduled (script: ScriptFile, enabled: boolean): Promise<void> {
        if (enabled) {
            const source = await this.scriptSource(script.file)
            if (digestOf(source) !== script.digest) {
                throw new Error('Script changed. Reload and review its permissions before scheduling.')
            }
        }
        this.approvals.set(path.resolve(script.file), script.digest, script.manifest.permissions, enabled)
        await this.refreshSchedules()
    }

    private async refreshSchedules (): Promise<void> {
        const wanted = new Map<string, number>()
        if (fs.existsSync(this.folder)) {
            for (const script of await this.list().catch(() => [])) {
                if (this.isScheduled(script) && script.manifest.everyMs) {
                    wanted.set(script.file, script.manifest.everyMs)
                }
            }
        }
        for (const [file, timer] of this.timers) {
            if (!wanted.has(file)) {
                clearInterval(timer)
                this.timers.delete(file)
            }
        }
        for (const [file, every] of wanted) {
            if (!this.timers.has(file)) {
                this.timers.set(file, setInterval(() => {
                    if (!this.runs.some(r => r.file === file && r.running)) {
                        this.run(file, {}, true).catch(e => this.notifications.error('Scheduled script', String(e)))
                    }
                }, every))
            }
        }
    }
}
