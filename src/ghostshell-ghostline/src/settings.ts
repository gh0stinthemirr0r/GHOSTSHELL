import { Injectable } from '@angular/core'
import { SettingsTabProvider } from 'ghostshell-settings'
import { GhostLineSettingsTabComponent } from './components/ghostlineSettingsTab.component'

/** @hidden */
@Injectable()
export class GhostLineSettingsTabProvider extends SettingsTabProvider {
    id = 'ghostline'
    icon = 'keyboard'
    title = 'GhostLine'
    weight = -8
    prioritized = true

    getComponentType (): any {
        return GhostLineSettingsTabComponent
    }
}
