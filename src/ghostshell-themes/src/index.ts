/* eslint-disable @typescript-eslint/no-extraneous-class */
import { NgModule } from '@angular/core'
import { CommonModule } from '@angular/common'
import { FormsModule } from '@angular/forms'
import GhostShellCoreModule, { ConfigProvider, Theme, CommandProvider, HotkeyProvider, HotkeysService, WelcomeSectionProvider } from 'ghostshell-core'
import { TerminalColorSchemeProvider } from 'ghostshell-terminal'
import { SettingsTabProvider } from 'ghostshell-settings'

import { NeonGridTheme } from './theme'
import { NeonGridColorSchemes } from './colorSchemes'
import { NeonGridConfigProvider } from './config'
import { NeonGridCommandProvider, NeonGridHotkeyProvider } from './commands'
import { NeonGridSettingsTabProvider } from './settings'
import { NeonGridSettingsTabComponent } from './components/neonGridSettingsTab.component'
import { WelcomeThemeSectionComponent } from './components/welcomeThemeSection.component'
import { NeonGridWelcomeSectionProvider } from './welcome'
import { ThemePackService } from './themePack.service'

/**
 * ghostshell-themes — NEON GRID design system and theme packs (P2: F-201, F-202, F-206).
 */
@NgModule({
    imports: [
        CommonModule,
        FormsModule,
        GhostShellCoreModule,
    ],
    providers: [
        { provide: Theme, useClass: NeonGridTheme, multi: true },
        { provide: TerminalColorSchemeProvider, useClass: NeonGridColorSchemes, multi: true },
        { provide: ConfigProvider, useClass: NeonGridConfigProvider, multi: true },
        { provide: CommandProvider, useClass: NeonGridCommandProvider, multi: true },
        { provide: HotkeyProvider, useClass: NeonGridHotkeyProvider, multi: true },
        { provide: SettingsTabProvider, useClass: NeonGridSettingsTabProvider, multi: true },
        { provide: WelcomeSectionProvider, useClass: NeonGridWelcomeSectionProvider, multi: true },
    ],
    declarations: [
        NeonGridSettingsTabComponent,
        WelcomeThemeSectionComponent,
    ],
})
export default class GhostShellThemesModule {
    constructor (packs: ThemePackService, hotkeys: HotkeysService) {
        hotkeys.hotkey$.subscribe(hotkey => {
            if (hotkey === 'ghostshell-cycle-theme-pack') {
                packs.cyclePack()
            }
            if (hotkey === 'ghostshell-theme-pack-picker') {
                packs.pick()
            }
            if (hotkey === 'ghostshell-toggle-focus-mode') {
                packs.toggleFocus()
            }
        })
    }
}

export * from './packs'
export { ThemePackService } from './themePack.service'
