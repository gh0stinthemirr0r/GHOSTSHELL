import { Injectable } from '@angular/core'
import { CommandProvider, Command, CommandContext, HotkeyProvider, HotkeyDescription, ConfigService } from 'ghostshell-core'
import { AMBIENT_KINDS } from './presets'

export function toggleFx (config: ConfigService): void {
    config.store.fx.enabled = !config.store.fx.enabled
    config.save()
}

/** Command palette entries for GhostFX */
@Injectable()
export class GhostFxCommandProvider extends CommandProvider {
    constructor (private config: ConfigService) {
        super()
    }

    async provide (_context: CommandContext): Promise<Command[]> {
        const commands: Command[] = [{
            id: 'ghostshell:toggle-fx',
            label: 'GhostFX: toggle all effects',
            run: async () => toggleFx(this.config),
        }]
        for (const kind of AMBIENT_KINDS) {
            commands.push({
                id: `ghostshell:ambient:${kind.id}`,
                label: `GhostFX ambient: ${kind.name}`,
                run: async () => {
                    this.config.store.fx.overrides.ambient = kind.id
                    this.config.save()
                },
            })
        }
        commands.push({
            id: 'ghostshell:ambient:pack',
            label: 'GhostFX ambient: follow theme pack',
            run: async () => {
                this.config.store.fx.overrides.ambient = null
                this.config.save()
            },
        })
        return commands
    }
}

/** @hidden */
@Injectable()
export class GhostFxHotkeyProvider extends HotkeyProvider {
    async provide (): Promise<HotkeyDescription[]> {
        return [{ id: 'ghostshell-toggle-fx', name: 'Toggle GhostFX effects' }]
    }
}
