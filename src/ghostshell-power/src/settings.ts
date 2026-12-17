import { Injectable } from '@angular/core'
import { SettingsTabProvider } from 'ghostshell-settings'
import { PowerSettingsTabComponent } from './components/powerSettingsTab.component'

/** @hidden */
@Injectable()
export class PowerSettingsTabProvider extends SettingsTabProvider {
    id = 'session-tools'
    icon = 'toolbox'
    title = 'Session tools'
    weight = -7
    prioritized = true

    getComponentType (): any {
        return PowerSettingsTabComponent
    }
}
