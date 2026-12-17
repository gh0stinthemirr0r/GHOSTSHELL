import { Injectable } from '@angular/core'
import { SettingsTabProvider } from 'ghostshell-settings'
import { GhostFxSettingsTabComponent } from './components/ghostFxSettingsTab.component'

/** @hidden */
@Injectable()
export class GhostFxSettingsTabProvider extends SettingsTabProvider {
    id = 'ghostfx'
    icon = 'magic'
    title = 'GhostFX'
    weight = -9
    prioritized = true

    getComponentType (): any {
        return GhostFxSettingsTabComponent
    }
}
