import { TerminalColorScheme } from 'ghostshell-core'

/**
 * Extend to add more terminal color schemes
 */
export abstract class TerminalColorSchemeProvider {
    abstract getSchemes (): Promise<TerminalColorScheme[]>
}
