import { Component, Injectable } from '@angular/core'
import { ConfigService } from 'ghostshell-core'
import { SettingsTabProvider } from 'ghostshell-settings'

/** @hidden */
@Component({
    templateUrl: './toolboxSettingsTab.component.pug',
})
export class ToolboxSettingsTabComponent {
    metrics = [
        { id: 'cpu', name: 'CPU' },
        { id: 'mem', name: 'Memory' },
        { id: 'disk', name: 'Disk' },
    ]

    constructor (public config: ConfigService) { }

    get t (): any {
        return this.config.store.toolbox
    }

    save (): void {
        this.config.save()
    }

    get targets (): string {
        return (this.t.host.pingTargets ?? []).join(', ')
    }

    setTargets (text: string): void {
        const targets = text.split(/[\s,;]+/).filter(t => /^[\w.:-]+$/.test(t)).slice(0, 4)
        this.t.host.pingTargets = targets
        this.save()
    }
}

/** @hidden */
@Injectable()
export class ToolboxSettingsTabProvider extends SettingsTabProvider {
    id = 'toolbox'
    icon = 'screwdriver-wrench'
    title = 'Toolbox'
    weight = -6
    prioritized = true

    getComponentType (): any {
        return ToolboxSettingsTabComponent
    }
}
