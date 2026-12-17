/* eslint-disable @typescript-eslint/no-extraneous-class */
import { NgModule } from '@angular/core'
import { CommonModule } from '@angular/common'
import { FormsModule } from '@angular/forms'
import GhostShellCoreModule, { ConfigProvider, CommandProvider, HotkeyProvider, HotkeysService, TabContextMenuItemProvider } from 'ghostshell-core'
import { TerminalDecorator } from 'ghostshell-terminal'
import { SettingsTabProvider } from 'ghostshell-settings'

import './power.scss'
import { SessionReviewTabComponent } from './components/sessionReviewTab.component'
import { PowerDecorator } from './decorator'
import { OperationsTabComponent } from './operations/operationsTab.component'
import { PowerConfigProvider } from './config'
import { PowerCommandProvider, PowerHotkeyProvider, PowerContextMenu } from './commands'
import { PowerSettingsTabProvider } from './settings'
import { PowerSettingsTabComponent } from './components/powerSettingsTab.component'
import { ImportSessionsModalComponent } from './importers/importSessionsModal.component'
import { ScriptsTabComponent } from './scripting/scriptsTab.component'
import { ScratchpadTabComponent } from './scratchpad/scratchpadTab.component'
import { HexViewTabComponent } from './hex/hexViewTab.component'
import { MacroService } from './scripting/macro.service'
import { PowerService } from './power.service'
import { ButtonBarService } from './buttons/buttonBar.service'
import { TabSwitcherService } from './tabs/tabSwitcher.service'

/**
 * ghostshell-power — session tools (P5/P7): keyword highlighting and triggers (F-504),
 * session logging (F-506), broadcast command window (F-502), anti-idle (F-507),
 * prompt marks and navigation (F-701), snippets (F-703), buffer export (F-712).
 */
@NgModule({
    imports: [
        CommonModule,
        FormsModule,
        GhostShellCoreModule,
    ],
    providers: [
        { provide: TerminalDecorator, useClass: PowerDecorator, multi: true },
        { provide: ConfigProvider, useClass: PowerConfigProvider, multi: true },
        { provide: CommandProvider, useClass: PowerCommandProvider, multi: true },
        { provide: HotkeyProvider, useClass: PowerHotkeyProvider, multi: true },
        { provide: TabContextMenuItemProvider, useClass: PowerContextMenu, multi: true },
        { provide: SettingsTabProvider, useClass: PowerSettingsTabProvider, multi: true },
    ],
    declarations: [
        SessionReviewTabComponent,
        OperationsTabComponent,
        PowerSettingsTabComponent,
        ImportSessionsModalComponent,
        ScriptsTabComponent,
        ScratchpadTabComponent,
        HexViewTabComponent,
    ],
})
export default class GhostShellPowerModule {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    constructor (hotkeys: HotkeysService, power: PowerService, buttons: ButtonBarService, macros: MacroService, tabSwitcher: TabSwitcherService) {
        if (process.env.GHOSTSHELL_DEV) {
            // dev builds: inspect from DevTools / the test driver
            (window as any).__power = power
        }
        hotkeys.hotkey$.subscribe(hotkey => {
            switch (hotkey) {
                case 'ghostshell-command-window':
                    power.toggleCommandWindow()
                    break
                case 'ghostshell-mark-mode':
                    power.activeTools?.markMode?.toggle()
                    break
                case 'ghostshell-toggle-logging':
                    power.activeTools?.toggleLogging()
                    break
                case 'ghostshell-previous-prompt':
                    power.activeTools?.marks?.previous()
                    break
                case 'ghostshell-next-prompt':
                    power.activeTools?.marks?.next()
                    break
            }
        })
    }
}

export { PowerService } from './power.service'
export { ScriptingService } from './scripting/scripting.service'
export { MacroService } from './scripting/macro.service'
export { ButtonBarService } from './buttons/buttonBar.service'
export { TabSwitcherService } from './tabs/tabSwitcher.service'
export { PrintService } from './printing/print.service'
export { PACKS } from './highlight/packs'
export * from './highlight/rules'
