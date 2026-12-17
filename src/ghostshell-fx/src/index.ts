/* eslint-disable @typescript-eslint/no-extraneous-class */
import { NgModule } from '@angular/core'
import { CommonModule } from '@angular/common'
import { FormsModule } from '@angular/forms'
import GhostShellCoreModule, { ConfigProvider, CommandProvider, HotkeyProvider, HotkeysService, ConfigService } from 'ghostshell-core'
import { TerminalDecorator } from 'ghostshell-terminal'
import { SettingsTabProvider } from 'ghostshell-settings'

import './fx.scss'
import { GhostFxDecorator } from './decorator'
import { GhostFxConfigProvider } from './config'
import { GhostFxCommandProvider, GhostFxHotkeyProvider, toggleFx } from './commands'
import { GhostFxSettingsTabProvider } from './settings'
import { GhostFxSettingsTabComponent } from './components/ghostFxSettingsTab.component'

/**
 * ghostshell-fx — GhostFX GPU post-processing, ambient backgrounds and
 * event-reactive effects (P2: F-203, F-204, F-205, F-207, F-208, F-210, F-211).
 */
@NgModule({
    imports: [
        CommonModule,
        FormsModule,
        GhostShellCoreModule,
    ],
    providers: [
        { provide: TerminalDecorator, useClass: GhostFxDecorator, multi: true },
        { provide: ConfigProvider, useClass: GhostFxConfigProvider, multi: true },
        { provide: CommandProvider, useClass: GhostFxCommandProvider, multi: true },
        { provide: HotkeyProvider, useClass: GhostFxHotkeyProvider, multi: true },
        { provide: SettingsTabProvider, useClass: GhostFxSettingsTabProvider, multi: true },
    ],
    declarations: [
        GhostFxSettingsTabComponent,
    ],
})
export default class GhostShellFxModule {
    constructor (hotkeys: HotkeysService, config: ConfigService) {
        hotkeys.hotkey$.subscribe(hotkey => {
            if (hotkey === 'ghostshell-toggle-fx') {
                toggleFx(config)
            }
        })
    }
}

export { FxService } from './fx.service'
export * from './presets'
