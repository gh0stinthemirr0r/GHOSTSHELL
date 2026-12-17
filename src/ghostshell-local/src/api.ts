import { BaseTerminalProfile } from 'ghostshell-terminal'

export type ShellType = 'unix' | 'powershell' | 'cmd'

export interface Shell {
    id: string
    name: string
    command: string
    args?: string[]
    env: Record<string, string>

    /**
     * Base path to which shell's internal FS is relative
     * Currently used for WSL only
     */
    fsBase?: string

    cwd?: string

    /**
     * Args that make the shell start in its own home directory (e.g. WSL's `--cd ~`).
     * Only applied when the session has no working directory of its own, since these
     * would otherwise override it.
     */
    homeDirArgs?: string[]

    /**
     * SVG icon
     */
    icon?: string

    shellType?: ShellType

    hidden?: boolean
}

/**
 * Extend to add support for more shells
 */
export abstract class ShellProvider {
    abstract provide (): Promise<Shell[]>
}


export interface SessionOptions {
    promptMode: 'inherit'|'native'|'starship'|'builtin'
    restoreFromPTYID: string | null
    command: string
    args: string[]
    /** See {@link Shell.homeDirArgs} */
    homeDirArgs: string[]
    cwd: string | null
    env: Record<string, string>
    width: number | null
    height: number | null
    shellType: ShellType | null
    pauseAfterExit: boolean
    runAsAdministrator: boolean

    /**
     * Base path to which cwd is relative, e.g. `\\wsl$\Ubuntu` for WSL shells.
     * Used to translate a POSIX cwd reported by the guest shell into a real Windows path.
     */
    fsBase: string | null
}

export interface LocalProfile extends BaseTerminalProfile {
    options: SessionOptions
}

export interface ChildProcess {
    pid: number
    ppid: number
    command: string
}

/** A local shell about to start, as a [[LocalShellIntegration]] sees it */
export interface LocalShellLaunch {
    promptMode?: SessionOptions['promptMode']
    command: string
    args: string[]
    env: Record<string, string>
    shellType: ShellType | null
}

/**
 * Extend to prepare local shells right before they start, e.g. to load shell integration into
 * PowerShell. Called for every new local session (not for restored ones) with the final command
 * line; return the arguments and environment to start it with, unchanged when it does not apply.
 * A failure is logged and the shell starts without the change.
 */
export abstract class LocalShellIntegration {
    abstract prepare (launch: LocalShellLaunch): Promise<Pick<LocalShellLaunch, 'args' | 'env'>>
}

export abstract class UACService {
    isAvailable = false

    abstract patchSessionOptionsForUAC (sessionOptions: SessionOptions): SessionOptions
}

export abstract class PTYProxy {
    abstract getID (): string
    abstract getPID (): Promise<number>
    abstract resize (columns: number, rows: number): Promise<void>
    abstract write (data: Buffer): Promise<void>
    abstract kill (signal?: string): Promise<void>
    abstract ackData (length: number): void
    abstract subscribe (event: string, handler: (..._: any[]) => void): void
    abstract unsubscribeAll (): void
    abstract getChildProcesses (): Promise<ChildProcess[]>
    abstract getTruePID (): Promise<number>
    abstract getWorkingDirectory (): Promise<string|null>
}

export abstract class PTYInterface {
    abstract spawn (...options: any[]): Promise<PTYProxy>
    abstract restore (id: string): Promise<PTYProxy|null>
}
