/* eslint-disable @typescript-eslint/no-extraneous-class */
import { NgModule } from '@angular/core'
import { CommonModule } from '@angular/common'
import { FormsModule } from '@angular/forms'
import GhostShellCoreModule, { ConfigProvider, CommandProvider } from 'ghostshell-core'
import { TerminalDecorator } from 'ghostshell-terminal'
import { SettingsTabProvider } from 'ghostshell-settings'
import { LocalShellIntegration } from 'ghostshell-local'

import './ghostline.scss'
import { GhostLineDecorator } from './decorator'
import { GhostLineConfigProvider } from './config'
import { GhostLineCommandProvider } from './commands'
import { GhostLineSettingsTabProvider } from './settings'
import { GhostLineSettingsTabComponent } from './components/ghostlineSettingsTab.component'
import { PowerShellIntegration } from './powershell/integration'

/**
 * ghostshell-ghostline — GhostLine, the first-party line editor for cmd.exe
 * (P4: F-401 Overlay Mode, F-402 editing, F-403 completion, F-404 history,
 * F-405 autosuggestions, F-406 highlighting, F-408 prompt segments, F-409 marks,
 * F-410 aliases, F-412 settings and diagnostics), and the PowerShell integration
 * (F-411: marks, prompt and completion around PSReadLine).
 */
@NgModule({
    imports: [
        CommonModule,
        FormsModule,
        GhostShellCoreModule,
    ],
    providers: [
        { provide: TerminalDecorator, useClass: GhostLineDecorator, multi: true },
        { provide: ConfigProvider, useClass: GhostLineConfigProvider, multi: true },
        { provide: CommandProvider, useClass: GhostLineCommandProvider, multi: true },
        { provide: SettingsTabProvider, useClass: GhostLineSettingsTabProvider, multi: true },
        { provide: LocalShellIntegration, useClass: PowerShellIntegration, multi: true },
    ],
    declarations: [
        GhostLineSettingsTabComponent,
    ],
})
export default class GhostShellGhostLineModule { }

export { HistoryService } from './services/history.service'
export { GhostLineService } from './services/ghostline.service'
export * from './engine/history'
export * from './engine/completion'
