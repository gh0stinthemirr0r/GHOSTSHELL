import { Injectable } from '@angular/core'
import { CommandProvider, Command, CommandContext, HotkeyProvider, HotkeyDescription } from 'ghostshell-core'
import { ThemePackService } from './themePack.service'
import { INTENSITIES } from './packs'

/** Command palette entries for NEON GRID (Ctrl+Shift+P → "Theme pack…", "Intensity") */
@Injectable()
export class NeonGridCommandProvider extends CommandProvider {
    constructor (private packs: ThemePackService) {
        super()
    }

    async provide (_context: CommandContext): Promise<Command[]> {
        const commands: Command[] = [
            {
                id: 'ghostshell:theme-pack-picker',
                label: 'Theme pack…',
                sublabel: `${this.packs.packs.length} packs: cyberpunk, synthwave, vaporwave, retro, editor classics, business, high contrast`,
                run: async () => this.packs.pick(),
            },
            {
                id: 'ghostshell:theme-pack-next',
                label: 'Theme pack: next',
                sublabel: `Now: ${this.packs.activePack.name}`,
                run: async () => this.packs.cyclePack(),
            },
        ]
        for (const intensity of INTENSITIES) {
            commands.push({
                id: `ghostshell:intensity:${intensity.id}`,
                label: `NEON GRID intensity: ${intensity.name}`,
                sublabel: intensity.description,
                run: async () => this.packs.setIntensity(intensity.id),
            })
        }
        commands.push({
            id: 'ghostshell:toggle-focus-mode',
            label: 'Toggle Focus mode (no motion)',
            run: async () => this.packs.toggleFocus(),
        })
        return commands
    }
}

/** @hidden */
@Injectable()
export class NeonGridHotkeyProvider extends HotkeyProvider {
    async provide (): Promise<HotkeyDescription[]> {
        return [
            { id: 'ghostshell-theme-pack-picker', name: 'Choose a NEON GRID theme pack' },
            { id: 'ghostshell-cycle-theme-pack', name: 'Cycle NEON GRID theme pack' },
            { id: 'ghostshell-toggle-focus-mode', name: 'Toggle Focus mode (no motion)' },
        ]
    }
}
