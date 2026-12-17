import * as fs from 'fs'
import * as path from 'path'
import { Component, Injector } from '@angular/core'
import { BaseTabComponent, PlatformService } from 'ghostshell-core'
import { ScriptFile, ScriptingService } from './scripting.service'
import { ScriptRun } from './scriptRun'

const NEW_SCRIPT = `// @name New script
// @description What this script does
// @permissions sessions

export default async function run () {
    const s = await gs.sessions.active()
    if (!s) {
        throw new Error('Focus a terminal first')
    }
    const output = await s.capture('echo hello')
    gs.log(output)
}
`

/**
 * Script runner (F-508): the scripts in the scripts folder with their permissions, runs
 * with live logs, stop, schedules.
 * @hidden
 */
@Component({
    selector: 'scripts-tab',
    templateUrl: './scriptsTab.component.pug',
})
export class ScriptsTabComponent extends BaseTabComponent {
    scripts: ScriptFile[] = []
    selected: ScriptRun|null = null
    error: string|null = null

    constructor (
        injector: Injector,
        public scripting: ScriptingService,
        private platform: PlatformService,
    ) {
        super(injector)
        this.setTitle('Scripts')
        this.icon = 'fas fa-scroll'
        this.subscribeUntilDestroyed(this.scripting.changed$, () => {
            this.selected ??= this.scripting.runs[0] ?? null
        })
        this.selected = this.scripting.runs[0] ?? null
        this.reload()
    }

    async reload (): Promise<void> {
        try {
            this.scripts = await this.scripting.list()
            this.error = null
        } catch (e) {
            this.error = e?.message ?? String(e)
        }
    }

    async run (script: ScriptFile): Promise<void> {
        try {
            const run = await this.scripting.run(script.file)
            if (run) {
                this.selected = run
            }
        } catch (e) {
            this.error = e?.message ?? String(e)
        }
    }

    edit (script: ScriptFile): void {
        this.platform.openPath(script.file)
    }

    openFolder (): void {
        this.platform.openPath(this.scripting.folder)
    }

    async newScript (): Promise<void> {
        await this.scripting.ensureFolder()
        let n = 1
        let file = path.join(this.scripting.folder, 'new-script.js')
        while (fs.existsSync(file)) {
            file = path.join(this.scripting.folder, `new-script-${++n}.js`)
        }
        await fs.promises.writeFile(file, NEW_SCRIPT, 'utf-8')
        await this.reload()
        this.platform.openPath(file)
    }

    nameOf (run: ScriptRun): string {
        return run.manifest.name
    }

    fsPermission (p: string): boolean {
        return p.startsWith('fs:')
    }

    async toggleSchedule (script: ScriptFile): Promise<void> {
        try {
            await this.scripting.setScheduled(script, !this.scripting.isScheduled(script))
            this.error = null
        } catch (error) {
            this.error = error?.message ?? String(error)
        }
    }

    everyText (ms: number): string {
        if (ms % 3600000 === 0) {
            return `${ms / 3600000} h`
        }
        if (ms % 60000 === 0) {
            return `${ms / 60000} min`
        }
        return `${Math.round(ms / 1000)} s`
    }

    // eslint-disable-next-line @typescript-eslint/explicit-module-boundary-types
    async getRecoveryToken (): Promise<any> {
        return null
    }
}
