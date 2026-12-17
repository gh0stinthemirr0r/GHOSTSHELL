import { Injectable } from '@angular/core'
import { SettingsTabProvider } from 'ghostshell-settings'
import { NeonGridSettingsTabComponent } from './components/neonGridSettingsTab.component'

/** @hidden */
@Injectable()
export class NeonGridSettingsTabProvider extends SettingsTabProvider {
    id = 'neon-grid'
    icon = 'bolt'
    title = 'NEON GRID'
    weight = -10
    prioritized = true

    getComponentType (): any {
        return NeonGridSettingsTabComponent
    }
}
