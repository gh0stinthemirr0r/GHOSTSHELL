import * as fs from 'fs/promises'
import * as path from 'path'
import { createHash } from 'crypto'

interface KeyLaunch { command: string, args: string[], env: Record<string, string>, promptMode?: string }
interface Plan {
    args: string[]
    env: Record<string, string>
    files: Record<string, string>
}

export interface NativeOptions {
    keys?: boolean
    marks?: boolean
    sessionHistory?: boolean
    keepSearch?: boolean
}

// Only fixed shell statements may appear in launch arguments. No shell gets text
// from a profile, a prompt segment or the history store through this channel.
const bashPrompt = [
    '__gs_prompt_result=$?',
    'if [[ -n ${__gs_seen_prompt-} ]]; then builtin printf "\\033]133;D;%d\\007" "$__gs_prompt_result"; fi',
    'builtin printf "\\033]133;A\\007"',
    '__gs_seen_prompt=1',
    'export -n PROMPT_COMMAND',
    'unset __gs_prompt_result',
].join('; ')

const zshMarks = [
    'if (( ! $+functions[__gs_before] && ! $+functions[__gs_after] )); then',
    '  function __gs_before { builtin printf "\\033]133;C\\007"; typeset -g __gs_executing=1 }',
    '  function __gs_after {',
    '    local result=$?',
    '    if [[ -n ${__gs_executing-} ]]; then builtin printf "\\033]133;D;%d\\007" "$result"; unset __gs_executing; fi',
    '    builtin printf "\\033]133;A\\007"',
    '  }',
    '  typeset -ga preexec_functions precmd_functions',
    '  preexec_functions+=(__gs_before)',
    '  precmd_functions+=(__gs_after)',
    'fi',
]

function zshKeys (keepSearch: boolean): string[] {
    const bindings = [
        ['^[[A', 'up-line-or-history', 'history-beginning-search-backward'],
        ['^[[B', 'down-line-or-history', 'history-beginning-search-forward'],
        ['^[OA', 'up-line-or-history', 'history-beginning-search-backward'],
        ['^[OB', 'down-line-or-history', 'history-beginning-search-forward'],
        ['^[.', 'undefined-key', 'insert-last-word'],
        ...keepSearch ? [] : [['^R', 'history-incremental-search-backward', 'history-incremental-search-backward']],
    ]
    return [
        'if [[ $(bindkey -lL main 2>/dev/null) == *" -A emacs main" ]]; then',
        ...bindings.map(([key, prior, widget]) =>
            '  case "$(bindkey -M emacs \'' + key + '\' 2>/dev/null)" in *" ' + prior + '"|*" undefined-key") bindkey -M emacs \'' + key + '\' ' + widget + ' ;; esac'),
        'fi',
    ]
}

const fishKeys = [
    'if test "$fish_key_bindings" = fish_default_key_bindings',
    'bind --user -M default \\eh >/dev/null 2>&1; or bind --user -M default \\eh history-search-backward',
    'bind --user -M default \\ej >/dev/null 2>&1; or bind --user -M default \\ej history-search-forward',
    'end',
]

const fishMarks = [
    'if not functions -q __gs_before; and not functions -q __gs_after; and not functions -q __gs_prompt',
    'function __gs_before --on-event fish_preexec; builtin printf "\\033]133;C\\007"; end',
    'function __gs_after --on-event fish_postexec; builtin printf "\\033]133;D;%d\\007" $status; end',
    'function __gs_prompt --on-event fish_prompt; builtin printf "\\033]133;A\\007"; end',
    'end',
]

const nuKeys = [
    "if ($env.config.edit_mode == 'emacs') and ($env.config.keybindings | all {|k| ($k.keycode != 'char_h') or ($k.modifier != 'alt') }) {",
    '$env.config.keybindings ++= [{ name: ghostline_history, modifier: alt, keycode: char_h, mode: emacs, event: { send: menu, name: history_menu } }]',
    '}',
].join(' ')

/** Restrict bootstrapping to plain interactive profiles. A positional script or
 * an unfamiliar host option could interpret appended arguments as script data. */
export function interactivePowerShell (args: string[]): boolean {
    let keepOpen = false
    for (let i = 0; i < args.length; i++) {
        const option = args[i]
        if (/^[-/](?:noe|noex|noexi|noexit)$/i.test(option)) { keepOpen = true; continue }
        if (/^[-/](?:nologo|noprofile|sta|mta|login)$/i.test(option)) { continue }
        if (/^[-/](?:c|command)$/i.test(option)) {
            return keepOpen && i === args.length - 2 && !!args[i + 1].trim() && args[i + 1].trim() !== '-' && !/[\r\n\0]/.test(args[i + 1])
        }
        return false
    }
    return true
}

// Editing stays in the shell. These bindings never emit accepted text or change the Enter key.
export function keyPlan (launch: KeyLaunch, dir: string, options: NativeOptions = {}): Plan | null {
    const exe = launch.command.split(/[\\/]/).pop()?.toLowerCase().replace(/\.exe$/, '')
    const { args, env } = launch
    const keys = options.keys !== false
    const session = options.sessionHistory === true
    const marks = options.marks === true
    const has = (name: string) => Object.keys(env).some(k => k.toUpperCase() === name)
    if (!keys && !marks && !session) { return null }
    if (launch.promptMode === 'native' || launch.promptMode === 'starship') { return null }
    const wsl = exe === 'wsl'
    if (wsl) {
        const rest = [...args]
        if (['-d', '--distribution'].includes(rest[0])) {
            if (!/^[a-z0-9][a-z0-9._-]{0,127}$/i.test(rest[1] ?? '')) { return null }
            rest.splice(0, 2)
        }
        if (!keys || rest.length && (rest.length !== 2 || rest[0] !== '--cd' || rest[1] !== '~')) { return null }
    } else if (args.some(a => !['-l', '--login', '-i', '--interactive'].includes(a))) { return null }
    if (exe === 'bash' || wsl) {
        const configureKeys = keys && !has('INPUTRC')
        if ((!configureKeys && (wsl || (!marks && !session))) ||
            wsl && (has('WSLENV') && !('WSLENV' in env) || /(?:^|:)INPUTRC(?:\/|:|$)/i.test(env.WSLENV || ''))) { return null }
        const input = [
            '$if Bash', '$if mode=emacs',
            '"\\e[A": history-search-backward', '"\\e[B": history-search-forward',
            '"\\eOA": history-search-backward', '"\\eOB": history-search-forward',
            '"\\e.": yank-last-arg',
            ...options.keepSearch ? [] : ['"\\C-r": reverse-search-history'],
            '$endif', '$endif',
            // Give the user's own bindings the final say.
            '$include /etc/inputrc', '$include ~/.inputrc', '',
        ].join('\n')
        const next = { ...env }
        if (configureKeys) { next.INPUTRC = dir + '/inputrc' }
        if (wsl) { next.WSLENV = [env.WSLENV, 'INPUTRC/pu'].filter(Boolean).join(':') }
        if (!wsl && marks && !has('PROMPT_COMMAND') && !has('PS0')) {
            next.PROMPT_COMMAND = bashPrompt
            next.PS0 = '\x1b]133;C\x07'
        }
        if (!wsl && session) { next.HISTFILE = '/dev/null' }
        return {
            args, files: configureKeys ? { inputrc: input } : {}, env: next,
        }
    }
    if (exe === 'zsh' && !has('ZDOTDIR')) {
        const source = (name: string) => 'if [[ "$HOME" == /* && -r "$HOME/' + name + '" ]]; then builtin source "$HOME/' + name + '"; fi\n'
        const early = (name: string) => 'typeset -g __gs_dot_dir="$ZDOTDIR"\nunset ZDOTDIR\n' + source(name) +
            'if (( ! ${+ZDOTDIR} )); then export ZDOTDIR="$__gs_dot_dir"; fi\nunset __gs_dot_dir\n'
        return {
            args, env: { ...env, ZDOTDIR: dir }, files: {
                '.zshenv': early('.zshenv'), '.zprofile': early('.zprofile'),
                '.zshrc': ['unset ZDOTDIR', source('.zshrc'), 'if [[ -o interactive ]]; then',
                    ...session ? ['builtin fc -p'] : [],
                    ...keys ? zshKeys(!!options.keepSearch) : [],
                    ...marks ? zshMarks : [],
                    'fi', ''].join('\n'),
            },
        }
    }
    if (exe === 'fish') {
        const init = [...keys ? fishKeys : [], ...marks ? fishMarks : []].join('\n')
        return { env, files: {}, args: [...args, ...session ? ['--private'] : [], ...init ? ['--init-command', init] : []] }
    }
    if (exe === 'nu' && args.every(a => a === '--login' || a === '-l')) {
        const init = [keys ? nuKeys : '', marks ? 'if ($env.config.shell_integration.osc133? != null) { $env.config.shell_integration.osc133 = true }' : ''].filter(Boolean).join('; ')
        return { env, files: {}, args: [...args, ...session ? ['--no-history'] : [], ...init ? ['--execute', init] : []] }
    }
    return null
}

/** Never overwrite a preexisting script, follow a redirected directory or trust a cached path. */
export async function writeIntegrationFiles (configPath: string, files: Record<string, string>): Promise<string|null> {
    const root = path.join(path.dirname(configPath), 'shell-integration')
    const dir = path.join(root, createHash('sha256').update(JSON.stringify(files)).digest('hex').slice(0, 24))
    try {
        for (const folder of [root, dir]) {
            try { await fs.mkdir(folder, { mode: 0o700 }) } catch (e) { if (e.code !== 'EEXIST') { throw e } }
            const info = await fs.lstat(folder)
            if (!info.isDirectory() || (process.getuid && (info.uid !== process.getuid() || (info.mode & 0o022)))) { return null }
        }
        for (const [name, data] of Object.entries(files)) {
            if (!['inputrc', '.zshenv', '.zprofile', '.zshrc', 'ghostshell.ps1'].includes(name)) { return null }
            const target = path.join(dir, name)
            try { await fs.writeFile(target, data, { flag: 'wx', mode: 0o600 }) } catch (e) { if (e.code !== 'EEXIST') { throw e } }
            const info = await fs.lstat(target)
            if (!info.isFile() || info.nlink !== 1 || info.size !== Buffer.byteLength(data) ||
                (process.getuid && (info.uid !== process.getuid() || (info.mode & 0o022))) || await fs.readFile(target, 'utf8') !== data) { return null }
        }
        if ((await fs.readdir(dir)).some(name => !Object.prototype.hasOwnProperty.call(files, name))) { return null }
        return dir
    } catch { return null }
}
